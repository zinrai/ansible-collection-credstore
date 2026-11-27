# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""What the credential module and its action plugin share.

Private to this collection: the leading underscore marks it, and its
contents may change in any release.

One delivery takes two calls to the host:

1. ``answer_key_request`` makes a key pair and answers with its certificate
   and its private key, sealed with the host key.
2. The controller encrypts the value to the certificate.
3. ``answer_delivery`` opens the sealed key, decrypts the value and puts it
   into the credstore.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import tempfile

# Fixed, not an option: it is the directory systemd itself uses for encrypted
# credentials, and the units name the same path.
CREDSTORE_DIR = "/etc/credstore.encrypted"

# No '.': '/' becomes '.' in the credential name, and with '.' allowed "a/b"
# and "a.b" would land in the same file. It also keeps "." and ".." out of
# the path under CREDSTORE_DIR.
SECRET_NAME = re.compile(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")

# The name the transit key is sealed under. '@' is outside SECRET_NAME, so
# a sealed key never passes for a credential.
TRANSIT_KEY_NAME = "transit@credstore"

# A sealed key is refused after this long. The two calls of one delivery are
# seconds apart; a sealed key found later in a log opens nothing.
TRANSIT_KEY_LIFETIME = "+10min"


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


def answer_key_request(module, directory, secret_name):
    """Answer the first call of a delivery with a key to encrypt the value to."""
    name = credential_name(secret_name)
    path = os.path.join(directory, name)

    # In check mode a credential that does not exist is answered at once,
    # not with a key: sealing a key would create the host key on a host
    # that has none, and check mode writes nothing.
    if module.check_mode and not os.path.lexists(path):
        return dict(changed=True, credential=name, path=path)

    private_key = make_private_key(module)
    return dict(
        changed=False,
        certificate=make_certificate(module, private_key),
        key=seal_private_key(module, private_key),
    )


def answer_delivery(module, directory, secret_name, sealed_key, envelope):
    """Answer the second call of a delivery: put the value into the credstore."""
    name = credential_name(secret_name)
    path = os.path.join(directory, name)

    private_key = open_sealed_key(module, sealed_key)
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


def seal_private_key(module, private_key):
    """Encrypt the private key with the host key, as text.

    Sealed and handed to the controller, not kept in a file until the second
    call: nothing is written, and nothing is left behind when the second
    call never comes.
    """
    sealed = run(
        module,
        "systemd-creds",
        [
            "encrypt",
            "--name=" + TRANSIT_KEY_NAME,
            "--with-key=host",
            "--not-after=" + TRANSIT_KEY_LIFETIME,
            "-",
            "-",
        ],
        data=private_key,
    )
    return sealed.decode()


def open_sealed_key(module, sealed_key):
    """Decrypt a private key that seal_private_key sealed on this host."""
    return run(
        module,
        "systemd-creds",
        ["decrypt", "--name=" + TRANSIT_KEY_NAME, "-", "-"],
        data=sealed_key.encode(),
    )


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
