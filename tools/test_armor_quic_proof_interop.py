#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic receipt checks for armor_quic_proof_interop."""

from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import armor_quic_proof_interop as proof


def client_call(output, scheme=0x0905, issuer="mixed-ecdsa-mldsa65", mode="accept", ocsp="none"):
    result = subprocess.CompletedProcess([], 0, output, "")
    with patch.object(proof.subprocess, "run", return_value=result) as invoke:
        accepted = proof.run_client(Path("/client"), 443, Path("/root.der"), scheme, issuer,
                                    mode, "direct", ocsp, Path("/good-ocsp.der"))
    return accepted, invoke.call_args.args[0]


def go_report():
    return {
        "client_hello": {"seen": True, "server_name": "localhost", "signature_schemes": [0x0905],
                         "issuer_offers": 1, "supported_curves": [proof.GROUP_ID],
                         "supported_protocols": ["armor-test"], "ocsp_requested": False},
        "mode": "accept", "proof_scheme_id": 0x0905, "transport_mode": "direct", "ocsp_mode": "none",
    }


class ReceiptTests(unittest.TestCase):
    def test_mixed_offer_order_is_independent_of_path_and_proof(self):
        for scheme in (0x0807, 0x0905):
            with self.subTest(scheme=scheme):
                line = (f"issuer_offer=000404030905\nPASS proof={scheme} issuers=2309,1027 "
                        "group=4588 alpn=armor-test stream=0 fin=1\n")
                accepted, _ = client_call(line, scheme=scheme)
                self.assertEqual(line.splitlines()[1], accepted)
                with self.assertRaises(proof.HarnessFailure):
                    client_call(line.replace("000404030905", "000409050403"), scheme=scheme)
                with self.assertRaises(proof.HarnessFailure):
                    client_call(line.replace("2309,1027", "1027,2309"), scheme=scheme)

    def test_receipt_is_exact_and_refusal_requires_both_lines(self):
        expected = "issuer_offer=000404030905\nPASS proof=2309 issuers=2309,1027 group=4588 alpn=armor-test stream=0 fin=1\n"
        for receipt in ("", "issuer_offer=000404030905\nissuer_offer=000404030905\n",
                        "issuer_offer=00020905\n", "issuer_offer=00050403090500\n", "issuer_offer=00040403\n"):
            with self.subTest(receipt=receipt), self.assertRaises(proof.HarnessFailure):
                client_call(receipt + expected.split("\n", 1)[1])
        for mode, offer in (("wrong-issuer", "00020905"), ("wrong-issuer-leaf", "00020403")):
            refusal = f"issuer_offer={offer}\nPASS refused={mode} evidence=none certificate=checked\n"
            client_call(refusal, mode=mode)
            for incomplete in refusal.splitlines(keepends=True):
                with self.subTest(incomplete=incomplete), self.assertRaises(proof.HarnessFailure):
                    client_call(incomplete, mode=mode)

    def test_go_must_report_one_extension_as_an_integer(self):
        proof.check_hello(go_report(), 0x0905, "accept", "localhost", "direct", "none")
        for count in (None, 0, 2, True, "1"):
            report = go_report()
            report["client_hello"]["issuer_offers"] = count
            with self.subTest(count=count), self.assertRaises(proof.HarnessFailure):
                proof.check_hello(report, 0x0905, "accept", "localhost", "direct", "none")

    def test_refused_ocsp_requires_known_good_control_receipt(self):
        output = ("issuer_offer=000404030905\nPASS refused=ocsp-revoked evidence=none "
                  "certificate=checked ocsp=reject control=verified\n")
        _, command = client_call(output, ocsp="revoked")
        self.assertIn("control=/good-ocsp.der", command)
        with self.assertRaises(proof.HarnessFailure):
            client_call(output.replace(" control=verified", ""), ocsp="revoked")


if __name__ == "__main__":
    unittest.main()
