# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Serve the secrets of the example on ./store.sock.

Stands in for a secret store, to try the collection without one: the
values sit in this file. Answers GET /<name> with the value, or with 404.
"""

from __future__ import annotations

import http.server
import os
import socketserver

SOCKET = "store.sock"
SECRETS = {
    "demo/db-password": b"example-password",
    "demo/api-token": b"example-token",
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        value = SECRETS.get(self.path.removeprefix("/"))
        if value is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    # The socket path, not the client's address: a Unix socket peer has none.
    def address_string(self):
        return SOCKET


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


def main():
    # Removed before binding, not after serving: a server stopped with
    # Ctrl-C leaves the socket behind, and binding to it again fails.
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    # umask, not chmod after bind: the socket is never open to others.
    os.umask(0o177)
    Server(SOCKET, Handler).serve_forever()


if __name__ == "__main__":
    main()
