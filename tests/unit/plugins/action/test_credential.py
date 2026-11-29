# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import tempfile
import unittest

from ansible.errors import AnsibleActionFail

from ansible_collections.zinrai.credstore.plugins.action import credential as action
from ansible_collections.zinrai.credstore.tests.unit.fakes import FakeSocket


class Fetch(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.socket = os.path.join(tempfile.mkdtemp(), "s")
        cls.server = FakeSocket(
            cls.socket,
            {
                "/web/db-password": (200, b"\x00pass word\n"),
                "/web/broken": (502, b"Bad Gateway\n"),
                "/web/empty": (204, b""),
            },
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_value_is_returned_byte_for_byte(self):
        self.assertEqual(
            action.fetch(self.socket, "web/db-password"), b"\x00pass word\n"
        )

    def test_missing_name_fails(self):
        with self.assertRaisesRegex(
            AnsibleActionFail, "web/none: not found in the secret store"
        ):
            action.fetch(self.socket, "web/none")

    def test_error_status_fails_and_its_body_is_not_a_value(self):
        with self.assertRaisesRegex(
            AnsibleActionFail, "web/broken: socket answered 502"
        ):
            action.fetch(self.socket, "web/broken")

    def test_success_status_other_than_200_fails(self):
        with self.assertRaisesRegex(
            AnsibleActionFail, "web/empty: socket answered 204"
        ):
            action.fetch(self.socket, "web/empty")

    def test_missing_socket_fails(self):
        with self.assertRaisesRegex(AnsibleActionFail, "web/db-password: socket"):
            action.fetch(self.socket + ".none", "web/db-password")


class Encrypt(unittest.TestCase):

    def test_certificate_that_is_not_one_fails(self):
        with self.assertRaisesRegex(AnsibleActionFail, "openssl cms"):
            action.encrypt(action.find_openssl(), b"one", "not a certificate")
