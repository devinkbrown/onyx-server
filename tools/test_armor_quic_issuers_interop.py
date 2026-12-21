#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the identities of the issuer tests behind a successful result."""

import unittest

import armor_quic_issuers_interop as issuers


class IssuerResults(unittest.TestCase):
    def setUp(self):
        schemes = "0401 0501 0601 0403 0503 0807 0804 0805 0806 0904 0905 0906".split()
        self.rows = [f"{i}/12 probe.test.QUIC issuer {scheme}...OK".encode("ascii")
                     for i, scheme in enumerate(schemes, 1)]
        self.summary = b"All 12 tests passed."

    def test_accept_complete_execution(self):
        for newline in (b"\n", b"\r\n"):
            issuers.check_tests(newline.join([*self.rows, self.summary, b""]))

    def test_reject_missing_or_replaced_case_despite_count(self):
        for first in (b"", self.rows[0].replace(b"0401", b"0501"),
                      self.rows[0].replace(b"OK", b"SKIP"), self.rows[1]):
            with self.subTest(first=first), self.assertRaises(issuers.HarnessFailure):
                issuers.check_tests(b"\n".join([first, *self.rows[1:], self.summary]))

    def test_require_one_final_summary(self):
        for tail in ([], [self.summary, self.summary], [self.summary, b"trailing diagnostics"]):
            with self.subTest(tail=tail), self.assertRaises(issuers.HarnessFailure):
                issuers.check_tests(b"\n".join([*self.rows, *tail]))


if __name__ == "__main__":
    unittest.main()
