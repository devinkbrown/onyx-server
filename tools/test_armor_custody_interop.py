#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for two-process acceptance evidence."""

from pathlib import Path
import signal
import unittest

import armor_custody_interop as fixture


class Receipts(unittest.TestCase):
    work = Path("private-fixture")
    listener = b"LISTENING 127.0.0.1:32456\n"
    signature = b"SIGNED mldsa65\n"
    success = b"PASS scheme=mldsa65 hrr=true generation=A echoed=31\n"
    unavailable = b"armor_custody_signer: failed\n"
    disconnected = b"armor_custody_server: EmptyOrEof\n"
    closed = b"armor_custody_server: ConnectionClosed\n"
    failed = b"armor_custody_server: InternalError\n"

    def accepted(self, result):
        return fixture.check_success_receipts(
            result, scheme="mldsa65", hrr=True, generation="A", echoed=31, work=self.work,
        )

    def refused(self, result, **kwargs):
        fixture.check_refusal_receipts(result, work=self.work, **kwargs)

    def test_matching_success_requires_both_processes_and_complete_output(self):
        result = (0, 0, self.signature, b"", self.listener + self.success, b"")
        self.assertEqual(self.listener, self.accepted(result))
        for field, value in (
            (0, 1), (1, 1), (2, b"SIGNED mldsa44\n"), (3, b"warning\n"),
            (4, self.listener), (4, self.listener * 2 + self.success),
            (4, self.listener + self.success.replace(b"true", b"false")),
            (4, self.listener + self.success.replace(b"31", b"0")),
            (4, self.listener + self.success * 2), (5, b"diagnostic\n"),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(fixture.HarnessFailure):
                self.accepted((*result[:field], value, *result[field + 1:]))

    def test_crash_does_not_count_as_a_refusal(self):
        result = (1, 1, b"", self.unavailable, b"", self.disconnected)
        self.refused(result)
        for field, value in (
            (0, -signal.SIGABRT), (1, -signal.SIGTERM), (0, 2), (1, 127),
            (2, self.signature), (3, b""), (4, self.listener), (5, b""), (5, self.failed),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(fixture.HarnessFailure):
                self.refused((*result[:field], value, *result[field + 1:]))

    def test_cancellation_has_distinct_signer_status(self):
        expected = dict(expected_signer_output=b"CANCELLED\n", expected_server_stdout=self.listener,
                        expected_server_error="ConnectionClosed")
        self.refused((0, 1, b"CANCELLED\n", b"", self.listener, self.closed), **expected)
        for outcome in ((1, b"", self.unavailable), (0, self.signature, b""),
                        (0, b"CANCELLED\n", b"warning\n")):
            with self.subTest(outcome=outcome), self.assertRaises(fixture.HarnessFailure):
                self.refused((outcome[0], 1, *outcome[1:], self.listener, self.closed), **expected)

    def test_refresh_failure_requires_a_started_listener_and_proof_failure(self):
        expected = dict(expected_server_stdout=self.listener)
        result = (1, 1, b"", self.unavailable, self.listener, self.failed)
        self.refused(result, **expected)
        for stdout, stderr in ((b"", self.failed), (self.listener, self.disconnected),
                               (self.listener + self.success, self.failed)):
            with self.assertRaises(fixture.HarnessFailure):
                self.refused((*result[:4], stdout, stderr), **expected)

    def test_private_output_is_never_repeated_in_a_failure(self):
        marker = b"test-private-marker"
        for payload in (marker, marker.hex().encode(), str(self.work).encode()):
            with self.assertRaises(fixture.HarnessFailure) as error:
                fixture.child_outputs_are_private((payload,), self.work, (marker,))
            self.assertNotIn(payload.decode(), str(error.exception))


if __name__ == "__main__":
    unittest.main()
