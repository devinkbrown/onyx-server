#!/usr/bin/env python3
"""Focused tests for Armor daemon certificate-chain measurements."""

from __future__ import annotations

import base64
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import armor_daemon_measure as measure


def fake_pem(der: bytes) -> bytes:
    encoded = base64.b64encode(der)
    lines = [encoded[index:index + 64] for index in range(0, len(encoded), 64)]
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(lines) + b"\n-----END CERTIFICATE-----\n"


class FakeTLS:
    def __init__(self, presented: tuple[bytes, ...], verified: tuple[bytes, ...]):
        self.presented = presented
        self.verified = verified

    def version(self) -> str:
        return "TLSv1.3"

    def selected_alpn_protocol(self) -> str:
        return measure.ALPN

    @property
    def session_reused(self) -> bool:
        return False

    def getpeercert(self, *, binary_form: bool = False) -> bytes | None:
        return self.presented[0] if binary_form else None

    def get_unverified_chain(self) -> list[bytes]:
        return list(self.presented)

    def get_verified_chain(self) -> list[bytes]:
        return list(self.verified)


def valid_trace() -> measure.HandshakeTrace:
    trace = measure.HandshakeTrace(None, lambda _message: None)
    trace.client_hellos = [{
        "supported_group_ids": sorted(measure.CLIENT_GROUPS),
        "direct_share_lengths": {str(group): 32 for group in measure.CLIENT_GROUPS},
    }]
    trace.server_hellos = [{"selected_group_id": measure.GROUPS[0]["id"], "server_share_length": 32}]
    trace.server_certificate_verifies = [{"signature_scheme_id": 0x0807, "signature_length": 64}]
    trace.server_finished_count = 1
    return trace


class CertificateProfileTests(unittest.TestCase):
    def test_short_chain_remains_the_default_and_keeps_two_verified_certificates(self) -> None:
        self.assertEqual(measure.CHAIN_SHORT, measure.parse_args([]).chain)
        self.assertEqual(measure.CHAIN_LONG_MLDSA65,
                         measure.parse_args(["--chain", "long-mldsa65"]).chain)
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            root_cert, root_key = work / "root.pem", work / "root.key"
            leaf_cert, leaf_key = work / "leaf.pem", work / "leaf.key"
            root_der, leaf_der = b"root-der", b"leaf-der"
            root_cert.write_bytes(fake_pem(root_der))
            leaf_cert.write_bytes(fake_pem(leaf_der))
            root_key.write_bytes(b"private root key")
            leaf_key.write_bytes(b"private leaf key")
            with mock.patch.object(measure.pq, "authority", return_value=(root_cert, root_key)) as authority, \
                 mock.patch.object(measure.pq, "leaf", return_value=(leaf_cert, leaf_key)) as leaf:
                identity, ca_file, presented, verified, manifest = measure.prepare_identity(
                    "/usr/bin/openssl", work, measure.CHAIN_SHORT,
                )
            authority.assert_called_once_with("/usr/bin/openssl", work, "ED25519")
            leaf.assert_called_once_with("/usr/bin/openssl", work, "ED25519", (root_cert, root_key))
            self.assertEqual((leaf_cert, leaf_key), identity)
            self.assertEqual(root_cert, ca_file)
            self.assertEqual((leaf_der,), presented)
            self.assertEqual((leaf_der, root_der), verified)
            self.assertEqual((1, 2), (manifest["presented_certificate_count"],
                                     manifest["verified_certificate_count"]))
            self.assertEqual(measure.CHAIN_SHORT, manifest["chain"])

    def test_long_chain_uses_pathlen_order_and_preflights_both_missing_links(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            der_by_name = {
                "root": b"R" * 256,
                "leaf": b"L" * 300,
                "ca65-1": b"A" * 4200,
                "ca65-2": b"B" * 4200,
                "ca65-3": b"C" * 4200,
                "ca44": b"D" * 4200,
            }

            def write_identity(cert: Path, key: Path, der: bytes) -> tuple[Path, Path]:
                cert.write_bytes(fake_pem(der))
                key.write_bytes(b"private key bytes")
                return cert, key

            def authority(_openssl: str, directory: Path, _algorithm: str) -> tuple[Path, Path]:
                return write_identity(directory / "root.pem", directory / "root.key", der_by_name["root"])

            def create_intermediate(_openssl: str, directory: Path, _parent: tuple[Path, Path],
                                    _algorithm: str, _pathlen: int, label: str) -> tuple[Path, Path]:
                short_label = label.replace("armor-daemon-", "")
                return write_identity(directory / f"{short_label}.pem", directory / f"{short_label}.key",
                                      der_by_name[short_label])

            def leaf(_openssl: str, directory: Path, _algorithm: str,
                     _issuer: tuple[Path, Path]) -> tuple[Path, Path]:
                return write_identity(directory / "leaf.pem", directory / "leaf.key", der_by_name["leaf"])

            complete = mock.Mock(returncode=0, stdout="leaf.pem: OK\n", stderr="")
            missing_leaf_issuer = mock.Mock(
                returncode=2,
                stdout="",
                stderr="error 20 at 0 depth lookup: unable to get local issuer certificate\n",
            )
            missing_root_child = mock.Mock(
                returncode=2,
                stdout="",
                stderr="error 20 at 3 depth lookup: unable to get local issuer certificate\n",
            )
            with mock.patch.object(measure.pq, "authority", side_effect=authority) as root_factory, \
                 mock.patch.object(measure.pq, "leaf", side_effect=leaf) as leaf_factory, \
                 mock.patch.object(measure.memory_pq, "create_intermediate", side_effect=create_intermediate) as ca_factory, \
                 mock.patch.object(measure.memory_pq, "verify_ca") as verify_ca, \
                 mock.patch.object(measure.subprocess, "run",
                                   side_effect=(complete, missing_leaf_issuer, missing_root_child)) as run:
                identity, root_cert, presented, verified, manifest = measure.prepare_identity(
                    "/usr/bin/openssl", work, measure.CHAIN_LONG_MLDSA65,
                )

            root_factory.assert_called_once_with("/usr/bin/openssl", work, "ML-DSA-65")
            self.assertEqual(
                [
                    ("ML-DSA-65", 3, "armor-daemon-ca65-1"),
                    ("ML-DSA-65", 2, "armor-daemon-ca65-2"),
                    ("ML-DSA-65", 1, "armor-daemon-ca65-3"),
                    ("ML-DSA-44", 0, "armor-daemon-ca44"),
                ],
                [(call.args[3], call.args[4], call.args[5]) for call in ca_factory.call_args_list],
            )
            self.assertEqual(4, verify_ca.call_count)
            leaf_factory.assert_called_once()
            self.assertEqual(root_cert.name, "root.pem")
            self.assertEqual([len(item) for item in presented], [300, 4200, 4200, 4200, 4200])
            self.assertEqual(6, len(verified))
            self.assertEqual(der_by_name["root"], verified[-1])
            self.assertEqual("long-mldsa65", manifest["chain"])
            self.assertEqual(5, manifest["presented_certificate_count"])
            self.assertEqual(6, manifest["verified_certificate_count"])
            self.assertGreater(manifest["presented_der_bytes"], 16384)
            self.assertEqual("verified", manifest["openssl_preflight"]["complete_chain"])
            self.assertEqual("refused", manifest["openssl_preflight"]["missing_leaf_issuer"])
            self.assertEqual(0, manifest["openssl_preflight"]["missing_leaf_issuer_depth"])
            self.assertEqual("refused", manifest["openssl_preflight"]["missing_root_child_intermediate"])
            self.assertEqual(3, manifest["openssl_preflight"]["missing_root_child_depth"])

            bundle = identity[0].read_bytes()
            expected_bundle = b"".join(fake_pem(der_by_name[name]) for name in
                                         ("leaf", "ca44", "ca65-3", "ca65-2", "ca65-1"))
            self.assertEqual(expected_bundle, bundle)
            complete_args = run.call_args_list[0].args[0]
            missing_leaf_args = run.call_args_list[1].args[0]
            missing_root_args = run.call_args_list[2].args[0]
            self.assertEqual(
                ["verify", "-trusted", str(root_cert), "-untrusted"],
                list(complete_args[1:5]),
            )
            self.assertEqual("localhost", complete_args[7])
            self.assertEqual(["-purpose", "sslserver"], list(complete_args[8:10]))
            self.assertEqual(str(identity[0].with_name("leaf.pem")), complete_args[-1])
            self.assertEqual(
                b"".join(fake_pem(der_by_name[name]) for name in ("ca44", "ca65-3", "ca65-2", "ca65-1")),
                Path(complete_args[5]).read_bytes(),
            )
            self.assertEqual(
                b"".join(fake_pem(der_by_name[name]) for name in ("ca65-3", "ca65-2", "ca65-1")),
                Path(missing_leaf_args[5]).read_bytes(),
            )
            self.assertEqual(
                b"".join(fake_pem(der_by_name[name]) for name in ("ca44", "ca65-3", "ca65-2")),
                Path(missing_root_args[5]).read_bytes(),
            )
            self.assertTrue(all((work / path).stat().st_mode & 0o077 == 0 for path in
                                ("root.key", "ca65-1.key", "ca65-2.key", "ca65-3.key", "ca44.key", "leaf.key")))


class HandshakeVerificationTests(unittest.TestCase):
    def test_certificate_verify_callback_parses_ed25519_scheme_and_signature_length(self) -> None:
        trace = measure.HandshakeTrace(None, lambda _message: None)
        body = b"\x08\x07\x00\x40" + b"S" * 64
        message = b"\x0f" + len(body).to_bytes(3, "big") + body
        trace.callback(None, "read", None, 22, 15, message)
        self.assertEqual([{"signature_scheme_id": 0x0807, "signature_length": 64}],
                         trace.server_certificate_verifies)
        self.assertFalse(trace.errors)

    def test_long_tls_profile_requires_exact_presented_and_verified_der_and_callbacks(self) -> None:
        presented = tuple(bytes([index]) * 4096 for index in range(1, 6))
        verified = (*presented, b"R" * 128)
        observation = measure.verify_tls(
            FakeTLS(presented, verified), valid_trace(), measure.GROUPS[0], presented[0],
            presented, verified, measure.CHAIN_LONG_MLDSA65,
        )
        self.assertEqual(5, observation["presented_certificate_count"])
        self.assertEqual(6, observation["verified_certificate_count"])
        self.assertEqual(measure.CHAIN_LONG_MLDSA65, observation["certificate_chain"])
        self.assertEqual(0x0807, observation["certificate_verify_scheme_id"])
        self.assertEqual(64, observation["certificate_verify_signature_bytes"])

    def test_tls_verification_rejects_chain_order_root_and_handshake_drift(self) -> None:
        presented = (b"leaf", b"intermediate-a", b"intermediate-b")
        verified = (*presented, b"root")
        cases = (
            (FakeTLS((presented[0], presented[2], presented[1]), verified), valid_trace()),
            (FakeTLS(presented, presented), valid_trace()),
            (FakeTLS(presented, verified), self.trace_with_bad_signature()),
            (FakeTLS(presented, verified), self.trace_with_hrr()),
            (FakeTLS(presented, verified), self.trace_without_finished()),
        )
        for peer, trace in cases:
            with self.subTest(trace=trace):
                with self.assertRaises(RuntimeError):
                    measure.verify_tls(
                        peer, trace, measure.GROUPS[0], presented[0], presented, verified,
                        measure.CHAIN_LONG_MLDSA65,
                    )

    @staticmethod
    def trace_with_bad_signature() -> measure.HandshakeTrace:
        trace = valid_trace()
        trace.server_certificate_verifies = [{"signature_scheme_id": 0x0905, "signature_length": 3309}]
        return trace

    @staticmethod
    def trace_with_hrr() -> measure.HandshakeTrace:
        trace = valid_trace()
        trace.hello_retry_request_count = 1
        return trace

    @staticmethod
    def trace_without_finished() -> measure.HandshakeTrace:
        trace = valid_trace()
        trace.server_finished_count = 0
        return trace


if __name__ == "__main__":
    unittest.main()
