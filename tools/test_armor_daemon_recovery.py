#!/usr/bin/env python3
"""Focused checks for the daemon TLS recovery fixture."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import armor_daemon_recovery as recovery


def server_hello(group_id: int = recovery.GROUP_ID) -> bytes:
    share = group_id.to_bytes(2, "big") + b"\x00\x01X"
    extensions = (
        b"\x00\x2b\x00\x02\x03\x04"
        + b"\x00\x33"
        + len(share).to_bytes(2, "big")
        + share
    )
    body = (
        b"\x03\x03"
        + b"R" * 32
        + b"\x00"
        + b"\x13\x01\x00"
        + len(extensions).to_bytes(2, "big")
        + extensions
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


def hello_retry_request() -> bytes:
    random = bytes.fromhex(
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
    )
    body = b"\x03\x03" + random + b"\x00\x13\x01\x00\x00\x00"
    return b"\x02" + len(body).to_bytes(3, "big") + body


class RecoveryHarnessTests(unittest.TestCase):
    def test_expiry_requires_passing_the_entire_last_second(self) -> None:
        with mock.patch.object(recovery, "time") as clock:
            clock.time.side_effect = [101.0, 101.999, 102.0]
            clock.monotonic.return_value = 0.0
            recovery.wait_for_expiry(101)
            self.assertEqual(clock.sleep.call_count, 2)

    def test_expiry_wait_stops_on_a_frozen_wall_clock(self) -> None:
        with mock.patch.object(recovery, "time") as clock:
            clock.time.return_value = 100.0
            clock.monotonic.side_effect = [0, 1, 5]
            with self.assertRaisesRegex(recovery.RecoveryFailure, "did not expire"):
                recovery.wait_for_expiry(101)
            clock.sleep.assert_called_once()

    def test_certificate_tool_matches_the_pinned_executable_and_library(self) -> None:
        for version in ("3.5.9", "4.1.1"):
            with self.subTest(version=version):
                recovery.check_certificate_tool(f"OpenSSL {version}")
                dated = f"OpenSSL {version} 1 Dec 2026"
                recovery.check_certificate_tool(f"{dated} (Library: {dated})")

    def test_certificate_tool_rejects_partial_or_inconsistent_versions(self) -> None:
        for line in ("", "LibreSSL 3.5.9", "OpenSSL 3.5.90", "OpenSSL 4.1.1-dev",
                     "OpenSSL 4.1.1 (Library: OpenSSL 3.5.9)",
                     "OpenSSL 3.5.9\nOpenSSL 4.1.1", "OpenSSL 3.5.8"):
            with self.subTest(line=line), self.assertRaises(RuntimeError):
                recovery.check_certificate_tool(line)

    def test_two_node_configs_keep_strict_tls_loopback_metrics_and_distinct_stores(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            one = recovery.render_config(
                1, 41001, 41002, 41003, recovery.SERVER_NAMES[1], root / "one/accounts.wal",
                root / "cert-a.pem", root / "key-a.pem", "node-secret-1", "cloak-secret-1",
            )
            two = recovery.render_config(
                2, 42001, 42002, 42003, recovery.SERVER_NAMES[2], root / "two/accounts.wal",
                root / "cert-a.pem", root / "key-a.pem", "node-secret-2", "cloak-secret-2",
            )
        for text in (one, two):
            self.assertIn("num_shards = 1", text)
            self.assertIn("require_hybrid_kex = true", text)
            self.assertIn('groups = ["X25519MLKEM768"]', text)
            self.assertIn('alpn = ["irc"]', text)
            self.assertIn("enable_tls12 = false", text)
            self.assertIn("enable_resumption = false", text)
            self.assertNotIn("request_client_cert", text)
            self.assertNotIn("allow_mldsa_client_cert", text)
            self.assertIn('bind = "127.0.0.1"', text)
            self.assertIn('interval = "1s"', text)
        self.assertIn("id = 1", one)
        self.assertIn("id = 2", two)
        self.assertIn("41001", one)
        self.assertIn("42001", two)
        self.assertIn("one/accounts.wal", one)
        self.assertIn("two/accounts.wal", two)

    def test_start_node_defaults_to_no_client_certificate_and_supports_mldsa_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cert = mock.Mock()
            cert.leaf_cert = root / "leaf.pem"
            cert.leaf_key = root / "leaf.key"
            process = mock.Mock()
            process.poll.return_value = None

            with (
                mock.patch.object(recovery, "check_config"),
                mock.patch.object(recovery.subprocess, "Popen", return_value=process),
                mock.patch.object(recovery.lifecycle, "wait_listener_endpoint_inodes", return_value={}),
                mock.patch.object(recovery, "wait_daemon_ready"),
                mock.patch.object(recovery, "stop_process_group"),
                recovery.contextlib.ExitStack() as stack,
            ):
                default = recovery.start_node(
                    stack, Path("/bin/true"), root / "default", 1, (41001, 41002, 41003), cert,
                )
                opted_in = recovery.start_node(
                    stack, Path("/bin/true"), root / "opted-in", 1, (42001, 42002, 42003), cert,
                    request_mldsa=True,
                )

            default_text = default.config.read_text(encoding="utf-8")
            opt_in_text = opted_in.config.read_text(encoding="utf-8")
        self.assertNotIn("request_client_cert", default_text)
        self.assertNotIn("allow_mldsa_client_cert", default_text)
        self.assertIn("request_client_cert = true", opt_in_text)
        self.assertIn("allow_mldsa_client_cert = true", opt_in_text)
        self.assertIn('alpn = ["irc"]', opt_in_text)

    def test_expiry_metric_parser_requires_one_exact_default_series(self) -> None:
        exposition = (
            "# HELP onyx_tls_certificate_expiry_days Whole days until expiry\n"
            'onyx_tls_certificate_expiry_days{source="default",server_name=""} 13\n'
            'onyx_tls_certificate_expiry_days{source="sni",server_name="irc.test"} 60\n'
        )
        self.assertEqual(13, recovery.parse_expiry_metric(exposition))
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.parse_expiry_metric(exposition.replace("source=\"default\",server_name=\"\"} 13\n", ""))
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.parse_expiry_metric(
                exposition + 'onyx_tls_certificate_expiry_days{source="default",server_name=""} 12\n'
            )
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.parse_expiry_metric(
                exposition.replace('source="default",server_name=""} 13',
                                    'source="default",server_name=""} invalid')
            )

    def test_metric_deadline_uses_floor_and_distinguishes_alert_threshold(self) -> None:
        now = 1_800_000_000
        deadline_a = now + recovery.CERT_A_DAYS * 86_400
        deadline_b = now + recovery.CERT_B_DAYS * 86_400
        self.assertEqual(recovery.CERT_A_DAYS, recovery.expected_metric_days(deadline_a, now))
        self.assertEqual(recovery.CERT_B_DAYS, recovery.expected_metric_days(deadline_b, now))
        self.assertTrue(recovery.metric_matches_deadline(recovery.CERT_A_DAYS - 1, deadline_a, now))
        self.assertTrue(recovery.metric_matches_deadline(recovery.CERT_B_DAYS, deadline_b, now))
        self.assertFalse(recovery.metric_matches_deadline(recovery.CERT_A_DAYS - 3, deadline_a, now))
        self.assertLess(recovery.CERT_A_DAYS, recovery.ALERT_THRESHOLD_DAYS)
        self.assertGreaterEqual(recovery.CERT_B_DAYS, recovery.ALERT_THRESHOLD_DAYS)

    def test_server_hello_parser_requires_the_hybrid_group_without_retry(self) -> None:
        observed = recovery.parse_server_hello(server_hello())
        self.assertEqual({"hello_retry_request": False, "group_id": 4588, "share_length": 1}, observed)
        wrong = recovery.parse_server_hello(server_hello(0x001D))
        self.assertEqual(0x001D, wrong["group_id"])
        self.assertTrue(recovery.parse_server_hello(hello_retry_request())["hello_retry_request"])

    def test_rehash_response_checks_exact_failure_notice_and_382_note(self) -> None:
        notice = (
            b":recovery-1.test NOTICE rcoper1 :REHASH: TLS cert reload failed "
            b"(FileNotFound); keeping current certificates"
        )
        unchanged = (
            b":recovery-1.test 382 rcoper1 server.toml :Configuration reloaded "
            b"(1 oper bindings; TLS certificates unchanged)"
        )
        reloaded = (
            b":recovery-1.test 382 rcoper1 server.toml :Configuration reloaded "
            b"(1 oper bindings; TLS certificates reloaded)"
        )
        unchanged_no_op = (
            b":recovery-1.test 382 rcoper1 server.toml :Configuration reloaded "
            b"(1 oper bindings; TLS certificates unchanged (validated))"
        )
        recovery.check_rehash_response((notice, unchanged), "missing", "FileNotFound")
        recovery.check_rehash_response((reloaded,), "apply-B", None)
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.check_rehash_response((notice, reloaded), "missing", "FileNotFound")
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.check_rehash_response((notice, unchanged_no_op), "missing", "FileNotFound")
        with self.assertRaises(recovery.RecoveryFailure):
            recovery.check_rehash_response((b":server 382 nick file :TLS certificates unchanged",), "apply-B", None)

    def test_rehash_config_preserves_node_identity_and_carries_candidate_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process = mock.Mock()
            node = recovery.RecoveryNode(
                node_id=2,
                server_name=recovery.SERVER_NAMES[2],
                root=root,
                config=root / "server.toml",
                account_db=root / "private/accounts.wal",
                irc_port=42001,
                tls_port=42002,
                metrics_port=42003,
                process=process,
                log_path=root / "daemon.log",
                listener_inodes={42001: 1, 42002: 2, 42003: 3},
                node_secret="stable-node-secret",
                cloak_secret="stable-cloak-secret",
            )
            candidate = recovery.CertificateGeneration(
                label="B",
                issuer_algorithm="ML-DSA-65",
                issuer_cert=root / "root-b.pem",
                issuer_key=root / "root-b.key",
                leaf_cert=root / "leaf-b.pem",
                leaf_key=root / "leaf-b.key",
                leaf_der=b"leaf-b",
                issuer_der=b"root-b",
                not_after_unix=1_900_000_000,
                issuer_signature_id=recovery.MLDSA65_SIGNATURE_ID,
            )
            config = recovery.apply_candidate_config(node, candidate)
        self.assertIn('server_name = "recovery-2.test"', config)
        self.assertIn('account_db = "' + (root / "private/accounts.wal").as_posix() + '"', config)
        self.assertIn('cert_path = "' + (root / "leaf-b.pem").as_posix() + '"', config)
        self.assertIn('key_path = "' + (root / "leaf-b.key").as_posix() + '"', config)
        self.assertIn('secret_key = "stable-node-secret"', config)
        self.assertIn('secret = "stable-cloak-secret"', config)


if __name__ == "__main__":
    unittest.main()
