# Copyright (c) Hiroshi Umehara
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

"""One delivery from end to end: both calls of the host and the controller's step between them."""

from __future__ import annotations

import base64
import os
import shutil
import tempfile
import unittest

from ansible_collections.zinrai.credstore.plugins.action import credential as action
from ansible_collections.zinrai.credstore.plugins.module_utils import (
    _credstore as credstore,
)
from ansible_collections.zinrai.credstore.tests.unit.fakes import (
    FakeModule,
    read_credential,
    read_file,
)

BINARY_VALUE = bytes(range(256)) * 40 + b"pass word\n"
OPENSSL = shutil.which("openssl")


def key_directory():
    """A directory for the keys of deliveries, not made yet: the first call makes it."""
    return os.path.join(tempfile.mkdtemp(), "keys")


def keys_left(directory):
    if not os.path.exists(directory):
        return []
    return os.listdir(directory)


def first_call(module, directory, keys, secret_name, value):
    """Make the first call and the controller's step, and return the arguments of the second."""
    answer = credstore.answer_key_request(module, directory, keys, secret_name)
    return answer["key"], action.encrypt(OPENSSL, value, answer["certificate"])


def deliver(module, directory, keys, secret_name, value):
    """Make the two calls of one delivery, with the controller's step between them."""
    answer = credstore.answer_key_request(module, directory, keys, secret_name)
    if "certificate" not in answer:
        return answer
    envelope = action.encrypt(OPENSSL, value, answer["certificate"])
    return credstore.answer_delivery(
        module, directory, keys, secret_name, answer["key"], envelope
    )


class Delivery(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.keys = key_directory()
        self.module = FakeModule()

    def test_first_delivery_writes_the_value(self):
        answer = deliver(
            self.module, self.directory, self.keys, "web/db-password", BINARY_VALUE
        )

        self.assertEqual(
            answer,
            dict(
                changed=True,
                credential="web.db-password",
                path=os.path.join(self.directory, "web.db-password"),
            ),
        )
        self.assertEqual(
            read_credential(self.module, self.directory, "web.db-password"),
            BINARY_VALUE,
        )

    def test_same_value_leaves_the_file_untouched(self):
        deliver(self.module, self.directory, self.keys, "web/db-password", b"one")
        before = read_file(self.directory, "web.db-password")

        answer = deliver(
            self.module, self.directory, self.keys, "web/db-password", b"one"
        )

        self.assertFalse(answer["changed"])
        self.assertEqual(read_file(self.directory, "web.db-password"), before)

    def test_different_value_replaces_the_file(self):
        deliver(self.module, self.directory, self.keys, "web/db-password", b"one")

        answer = deliver(
            self.module, self.directory, self.keys, "web/db-password", b"two\n"
        )

        self.assertTrue(answer["changed"])
        self.assertEqual(
            read_credential(self.module, self.directory, "web.db-password"), b"two\n"
        )

    def test_file_is_readable_by_its_owner_only_when_new_and_when_replaced(self):
        path = os.path.join(self.directory, "web.db-password")

        deliver(self.module, self.directory, self.keys, "web/db-password", b"one")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

        deliver(self.module, self.directory, self.keys, "web/db-password", b"two")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_replacing_leaves_no_temporary_file(self):
        deliver(self.module, self.directory, self.keys, "web/db-password", b"one")
        deliver(self.module, self.directory, self.keys, "web/db-password", b"two")

        self.assertEqual(os.listdir(self.directory), ["web.db-password"])

    def test_file_that_does_not_decrypt_is_an_error_and_is_kept(self):
        with open(os.path.join(self.directory, "web.db-password"), "wb") as file:
            file.write(b"not a credential")

        with self.assertRaisesRegex(
            credstore.CredentialError, "exists but does not decrypt"
        ):
            deliver(self.module, self.directory, self.keys, "web/db-password", b"two")
        self.assertEqual(
            read_file(self.directory, "web.db-password"), b"not a credential"
        )

    def test_empty_value_is_refused_and_nothing_is_written(self):
        with self.assertRaisesRegex(credstore.CredentialError, "no value"):
            deliver(self.module, self.directory, self.keys, "web/db-password", b"")
        self.assertEqual(os.listdir(self.directory), [])


class CheckMode(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.keys = key_directory()

    def test_existing_credential_is_compared_and_not_written(self):
        deliver(FakeModule(), self.directory, self.keys, "web/db-password", b"one")
        before = read_file(self.directory, "web.db-password")
        module = FakeModule(check_mode=True)

        self.assertFalse(
            deliver(module, self.directory, self.keys, "web/db-password", b"one")[
                "changed"
            ]
        )
        self.assertTrue(
            deliver(module, self.directory, self.keys, "web/db-password", b"two")[
                "changed"
            ]
        )
        self.assertEqual(read_file(self.directory, "web.db-password"), before)
        self.assertEqual(keys_left(self.keys), [])


class Transit(unittest.TestCase):
    """What travels between the two calls, with real openssl."""

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.keys = key_directory()
        self.module = FakeModule()
        self.answer = credstore.answer_key_request(
            self.module, self.directory, self.keys, "web/db-password"
        )

    def second_call(self, key, envelope):
        return credstore.answer_delivery(
            self.module, self.directory, self.keys, "web/db-password", key, envelope
        )

    def test_envelope_does_not_hold_the_value(self):
        value = b"S3cr3t-Value-0123456789"

        envelope = action.encrypt(OPENSSL, value, self.answer["certificate"])

        self.assertNotIn(value.decode(), envelope)
        self.assertNotIn(value, base64.b64decode(envelope))

    def test_key_waits_readable_by_root_only(self):
        path = os.path.join(self.keys, self.answer["key"])

        self.assertEqual(os.stat(self.keys).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_record_of_a_delivery_opens_nothing_afterwards(self):
        envelope = action.encrypt(OPENSSL, b"one", self.answer["certificate"])
        self.second_call(self.answer["key"], envelope)

        with self.assertRaisesRegex(credstore.CredentialError, "is gone"):
            self.second_call(self.answer["key"], envelope)
        self.assertEqual(keys_left(self.keys), [])

    def test_failed_delivery_leaves_no_key(self):
        with self.assertRaises(credstore.CredentialError):
            self.second_call(self.answer["key"], "not an envelope")
        self.assertEqual(keys_left(self.keys), [])

    def test_name_that_is_not_a_key_is_refused(self):
        envelope = action.encrypt(OPENSSL, b"one", self.answer["certificate"])

        for key in ["../web.db-password", "", self.answer["key"] + "\n"]:
            with self.subTest(key=key), self.assertRaisesRegex(
                credstore.CredentialError, "is not the name of a key"
            ):
                self.second_call(key, envelope)

    def test_key_of_another_delivery_does_not_open_the_envelope(self):
        key, unused = first_call(
            self.module, self.directory, self.keys, "web/db-password", b"two"
        )
        envelope = action.encrypt(OPENSSL, b"one", self.answer["certificate"])

        with self.assertRaisesRegex(credstore.CredentialError, "openssl cms"):
            self.second_call(key, envelope)

    def test_altered_envelope_is_refused(self):
        envelope = bytearray(
            base64.b64decode(
                action.encrypt(OPENSSL, b"one", self.answer["certificate"])
            )
        )
        envelope[-20] ^= 1
        altered = base64.b64encode(bytes(envelope)).decode()

        with self.assertRaisesRegex(credstore.CredentialError, "openssl cms"):
            self.second_call(self.answer["key"], altered)
