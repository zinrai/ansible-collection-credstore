# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import tempfile
import unittest

from ansible_collections.zinrai.credstore.plugins.module_utils import (
    _credstore as credstore,
)
from ansible_collections.zinrai.credstore.tests.unit.fakes import FakeModule

# Only what needs no controller code is tested here: ansible-test runs the
# tests of module_utils without the controller's part of ansible-core. The
# two calls of a delivery are tested with the action plugin.


class KeyRequest(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.keys = os.path.join(tempfile.mkdtemp(), "keys")

    def test_answer_does_not_hold_the_private_key(self):
        answer = credstore.answer_key_request(
            FakeModule(), self.directory, self.keys, "web/db-password"
        )

        self.assertEqual(sorted(answer), ["certificate", "changed", "key"])
        self.assertNotIn("PRIVATE KEY", answer["certificate"])
        self.assertNotIn("PRIVATE KEY", answer["key"])

    def test_check_mode_answers_a_missing_credential_without_making_a_key(self):
        module = FakeModule(check_mode=True)

        answer = credstore.answer_key_request(
            module, self.directory, self.keys, "web/db-password"
        )

        self.assertEqual(
            answer,
            dict(
                changed=True,
                credential="web.db-password",
                path=os.path.join(self.directory, "web.db-password"),
            ),
        )
        self.assertFalse(os.path.exists(self.keys))


class CredentialName(unittest.TestCase):

    def test_slash_becomes_dot(self):
        self.assertEqual(
            credstore.credential_name("web/db-password"), "web.db-password"
        )

    def test_name_outside_the_contract_is_refused(self):
        for name in [
            "",
            "../x",
            "a/../b",
            "a.b",
            "a//b",
            "/a",
            "a/",
            "a b",
            "a\n",
            "a?b",
        ]:
            with self.subTest(name=name), self.assertRaises(credstore.CredentialError):
                credstore.credential_name(name)
