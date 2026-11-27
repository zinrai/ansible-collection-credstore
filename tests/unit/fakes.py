# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Stand-ins for what the unit tests cannot have: root, a host key, a socket."""

from __future__ import annotations

import http.server
import os
import shutil
import socketserver
import subprocess
import threading


class FakeModule:
    """Stands in for AnsibleModule.

    openssl is the real one. systemd-creds is imitated, since the real one
    needs root: like it, the imitation is randomized, binds what it encrypts
    to a name, and refuses what it did not encrypt.
    """

    def __init__(self, check_mode=False):
        self.check_mode = check_mode
        self.encryptions = 0

    def get_bin_path(self, name, required=False):
        if name == "systemd-creds":
            return name
        return shutil.which(name)

    def run_command(
        self, arguments, data=None, binary_data=False, encoding="utf-8", pass_fds=()
    ):
        if arguments[0] == "systemd-creds":
            return self.systemd_creds(arguments[1:], data)
        done = subprocess.run(
            arguments, input=data, capture_output=True, pass_fds=pass_fds, check=False
        )
        return done.returncode, done.stdout, done.stderr

    def systemd_creds(self, arguments, data):
        verb = arguments[0]
        name = arguments[1][len("--name=") :].encode()
        source = arguments[-2]
        if verb == "encrypt":
            self.encryptions += 1
            return 0, b"%d:%s:%s" % (self.encryptions, name, data), b""
        if source != "-":
            with open(source, "rb") as file:
                data = file.read()
        parts = data.split(b":", 2)
        if len(parts) != 3 or parts[1] != name:
            return 1, b"", b"Decryption failed"
        return 0, parts[2], b""


def read_credential(module, directory, name):
    """Return the value the fake systemd-creds finds in a credential file."""
    path = os.path.join(directory, name)
    rc, out, err = module.systemd_creds(["decrypt", "--name=" + name, path, "-"], None)
    assert rc == 0, err
    return out


def read_file(directory, name):
    with open(os.path.join(directory, name), "rb") as file:
        return file.read()


class FakeSocketHandler(http.server.BaseHTTPRequestHandler):
    """Answers a GET from the answers of its server."""

    def do_GET(self):
        status, body = self.server.answers.get(self.path, (404, b""))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # The socket path, not the client's address: a Unix socket peer has none.
    def address_string(self):
        return self.server.server_address

    def log_message(self, format, *args):
        pass


class FakeSocket(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """A Unix socket that serves answers, a dict of request path to (status, body)."""

    daemon_threads = True

    def __init__(self, path, answers):
        super().__init__(path, FakeSocketHandler)
        self.answers = answers
        threading.Thread(target=self.serve_forever, daemon=True).start()
