# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""What the credential module and its action plugin share.

Private to this collection: the leading underscore marks it, and its
contents may change in any release.

One delivery takes two calls to the host:

1. ``answer_key_request`` makes a key pair, keeps its private key in a file
   of KEY_DIR and answers with the certificate and the name of that file.
2. The controller encrypts the value to the certificate.
3. ``answer_delivery`` reads the private key and removes its file, decrypts
   the value and puts it into the credstore.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import secrets
import tempfile

# Fixed, not an option: it is the directory systemd itself uses for encrypted
# credentials, and the units name the same path.
CREDSTORE_DIR = "/etc/credstore.encrypted"

# No '.': '/' becomes '.' in the credential name, and with '.' allowed "a/b"
# and "a.b" would land in the same file. It also keeps "." and ".." out of
# the path under CREDSTORE_DIR.
SECRET_NAME = re.compile(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")

# Where the private key of a delivery waits for the second call.
# /run, not /var or /tmp: it is a tmpfs, so a key never reaches a disk, and
# one left by a run stopped between the two calls is gone at the next boot.
# Not /run/credstore: systemd looks for credentials there.
KEY_DIR = "/run/zinrai.credstore"

# The names of the files in KEY_DIR, checked before one is opened: the name
# comes back from the controller.
KEY_NAME = re.compile(r"[0-9a-f]{32}")


class CredentialError(Exception):
    """A failure whose message is meant for the user."""


def credential_name(secret_name):
    """Return the name of the credential that holds the secret of this name."""
    if not SECRET_NAME.fullmatch(secret_name):
        raise CredentialError(
            "%r is not a secret name: segments of letters, digits, '_' and '-' joined by '/'"
            % secret_name
        )
    return secret_name.replace("/", ".")


def require_root():
    """Fail unless running as root: the host key is readable by root only."""
    if os.geteuid() != 0:
        raise CredentialError(
            "must run as root: the host key is readable by root only; set become"
        )


def answer_key_request(module, directory, key_directory, secret_name):
    """Answer the first call of a delivery with a key to encrypt the value to."""
    name = credential_name(secret_name)
    path = os.path.join(directory, name)

    # In check mode a credential that does not exist is answered at once,
    # not with a key: there is nothing to compare the value with.
    if module.check_mode and not os.path.lexists(path):
        return dict(changed=True, credential=name, path=path)

    private_key = make_private_key(module)
    return dict(
        changed=False,
        certificate=make_certificate(module, private_key),
        key=keep_private_key(key_directory, private_key),
    )


def answer_delivery(module, directory, key_directory, secret_name, key, envelope):
    """Answer the second call of a delivery: put the value into the credstore."""
    name = credential_name(secret_name)
    path = os.path.join(directory, name)

    private_key = take_private_key(key_directory, key)
    value = open_envelope(module, private_key, envelope)
    if not value:
        raise CredentialError("no value")

    if holds_value(module, path, name, value):
        return dict(changed=False, credential=name, path=path)
    if not module.check_mode:
        write_credential(module, directory, name, value)
    return dict(changed=True, credential=name, path=path)


def holds_value(module, path, name, value):
    """Tell whether the credential at path exists and decrypts to value."""
    if not os.path.lexists(path):
        return False

    # Decrypted and compared, not compared as ciphertext: encryption is
    # randomized, so the same value never encrypts to the same bytes, and
    # every run would report a change.
    try:
        current = run(module, "systemd-creds", ["decrypt", "--name=" + name, path, "-"])
    except CredentialError as e:
        raise CredentialError(
            "%s exists but does not decrypt; remove it by hand if the host key changed: %s"
            % (path, e)
        )
    return current == value


def write_credential(module, directory, name, value):
    """Encrypt value with the host key and place it as the credential name."""
    encrypted = run(
        module,
        "systemd-creds",
        ["encrypt", "--name=" + name, "--with-key=host", "-", "-"],
        data=value,
    )

    # Written to a temporary file and renamed over the target, not written
    # in place: a path unit watching the target would otherwise fire on a
    # half-written file, and a crash would leave one behind.
    # os.rename, not module.atomic_move: atomic_move gives a new file the
    # mode the umask allows, 0644, where mkstemp made it 0600.
    os.makedirs(directory, mode=0o700, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix="." + name + ".")
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(encrypted)
            file.flush()
            os.fsync(file.fileno())
        os.rename(temporary, os.path.join(directory, name))
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def make_private_key(module):
    """Make the private key of one delivery, as PEM."""
    return run(
        module,
        "openssl",
        ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    )


def make_certificate(module, private_key):
    """Make the certificate the controller encrypts the value to, as PEM text."""
    certificate = run(
        module,
        "openssl",
        [
            "req",
            "-x509",
            "-new",
            "-key",
            "/dev/stdin",
            "-subj",
            "/CN=credstore",
            "-days",
            "1",
        ],
        data=private_key,
    )
    return certificate.decode()


def keep_private_key(directory, private_key):
    """Keep the private key in a file of directory, and return its name.

    Kept on the host, not handed to the controller sealed with the host
    key: Ansible may keep a record of what the module answers and receives,
    and a sealed key in it would open the value with the host key years
    later. A record of a file name opens nothing once the file is gone.
    """
    os.makedirs(directory, mode=0o700, exist_ok=True)
    key = secrets.token_hex(16)
    descriptor = os.open(
        os.path.join(directory, key), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    with os.fdopen(descriptor, "wb") as file:
        file.write(private_key)
    return key


def take_private_key(directory, key):
    """Return the private key kept under the name key, and remove its file."""
    if not KEY_NAME.fullmatch(key):
        raise CredentialError("%r is not the name of a key of this delivery" % key)
    path = os.path.join(directory, key)

    try:
        with open(path, "rb") as file:
            private_key = file.read()
    except FileNotFoundError:
        raise CredentialError("the key of this delivery is gone; deliver again")

    # Removed as soon as it is read, not after the value is decrypted: a
    # delivery that fails leaves no key behind either.
    os.unlink(path)
    return private_key


def open_envelope(module, private_key, envelope):
    """Decrypt the value the controller encrypted to the certificate."""
    try:
        encrypted = base64.b64decode(envelope, validate=True)
    except binascii.Error as e:
        raise CredentialError("value is not Base64: %s" % e)

    # The private key reaches openssl through a pipe, not a temporary file.
    reader, writer = os.pipe()
    try:
        os.write(writer, private_key)
        os.close(writer)
        return run(
            module,
            "openssl",
            [
                "cms",
                "-decrypt",
                "-binary",
                "-inform",
                "DER",
                "-inkey",
                "/dev/fd/%d" % reader,
            ],
            data=encrypted,
            pass_fds=(reader,),
        )
    finally:
        os.close(reader)


def run(module, command, arguments, data=None, pass_fds=()):
    """Run command with data on its standard input and return its output.

    Input and output are bytes: values and keys are not text.
    """
    path = module.get_bin_path(command, required=True)
    rc, out, err = module.run_command(
        [path] + arguments,
        data=data,
        binary_data=True,
        encoding=None,
        pass_fds=pass_fds,
    )
    if rc != 0:
        raise CredentialError(
            "%s %s: %s" % (command, arguments[0], err.decode(errors="replace").strip())
        )
    return out
