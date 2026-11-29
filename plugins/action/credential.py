# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""The controller's side of zinrai.credstore.credential.

One delivery:

1. Fetch the value from the socket.
2. Ask the host for a key: the first call of the module.
3. Encrypt the value to that key.
4. Hand the encrypted value to the host: the second call of the module.
"""

from __future__ import annotations

import base64
import http.client
import os
import shutil
import subprocess
import urllib.error

from ansible.errors import AnsibleActionFail
from ansible.module_utils.urls import open_url
from ansible.plugins.action import ActionBase

from ansible_collections.zinrai.credstore.plugins.module_utils._credstore import (
    CredentialError,
    credential_name,
)


class ActionModule(ActionBase):

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        arguments = self.read_arguments()

        # The value is fetched here and handed to the host, not returned by
        # a lookup: a lookup would make it a variable, which other tasks,
        # callbacks and fact caches can read.
        # Fetched before the host is asked for a key, not after: a name the
        # socket cannot serve stops the task before it touches the host.
        value = fetch(arguments["socket"], arguments["name"])

        # Looked up before the host is asked for a key, not when encrypting:
        # a key the host made for a delivery that cannot go on would stay.
        openssl = find_openssl()

        answer = self._execute_module(module_args=arguments, task_vars=task_vars)
        # No certificate: the call failed, or check mode already has its
        # answer. Either way the answer is the result of the task.
        if "certificate" not in answer:
            result.update(answer)
            return result

        delivery = dict(
            arguments,
            _key=answer["key"],
            _value=encrypt(openssl, value, answer["certificate"]),
        )
        result.update(self._execute_module(module_args=delivery, task_vars=task_vars))
        return result

    def read_arguments(self):
        """Return the arguments of the task, checked.

        Only name and socket are accepted: what the second call adds comes
        from this plugin, so a task that sets it fails as unsupported.
        """
        # Validated here, on the controller: the path type expands "~" and
        # environment variables, which must be the controller's.
        unused, arguments = self.validate_argument_spec(
            argument_spec=dict(
                name=dict(type="str", required=True),
                socket=dict(type="path", required=True),
            ),
        )

        # The name is checked before the socket is asked, not left to the
        # host: a name such as "a?b" would otherwise ask the socket for "a".
        try:
            credential_name(arguments["name"])
        except CredentialError as e:
            raise AnsibleActionFail(str(e))

        return arguments


def fetch(socket_path, name):
    """Return the value the socket serves under name, as bytes."""
    # timeout=None: the backend's own failure, with its reason, must reach
    # the operator, not a timeout of ours.
    try:
        response = open_url(
            "http://socket/" + name,
            unix_socket=socket_path,
            timeout=None,
            use_proxy=False,
        )
        status = response.status
        body = response.read()
    except urllib.error.HTTPError as e:
        if e.code == http.client.NOT_FOUND:
            raise AnsibleActionFail("%s: not found in the secret store" % name)
        raise AnsibleActionFail("%s: socket answered %d %s" % (name, e.code, e.reason))
    except (OSError, http.client.HTTPException) as e:
        raise AnsibleActionFail("%s: socket %s: %s" % (name, socket_path, e))

    # 200 only: the contract gives no meaning to another success status.
    if status != http.client.OK:
        raise AnsibleActionFail("%s: socket answered %d" % (name, status))
    return body


def find_openssl():
    """Return the path of openssl on the controller."""
    openssl = shutil.which("openssl")
    if openssl is None:
        raise AnsibleActionFail("openssl is not on the PATH of the controller")
    return openssl


def encrypt(openssl, value, certificate):
    """Encrypt value to the certificate of the host and return it as text.

    From here on only this ciphertext exists outside this process: Ansible
    may log, store or echo the arguments of a module wherever it likes, and
    none of that opens without the private key, which the host removes when
    the delivery is done.
    """
    # Value and certificate reach openssl through pipes, not through
    # temporary files or arguments.
    reader, writer = os.pipe()
    try:
        os.write(writer, certificate.encode())
        os.close(writer)
        done = subprocess.run(
            [
                openssl,
                "cms",
                "-encrypt",
                "-binary",
                "-aes-256-gcm",
                "-outform",
                "DER",
                "-recip",
                "/dev/fd/%d" % reader,
            ],
            input=value,
            capture_output=True,
            pass_fds=(reader,),
            check=False,
        )
    finally:
        os.close(reader)

    if done.returncode != 0:
        raise AnsibleActionFail(
            "openssl cms: %s" % done.stderr.decode(errors="replace").strip()
        )
    return base64.b64encode(done.stdout).decode()
