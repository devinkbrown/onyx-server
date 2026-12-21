# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline tests for the local Pebble ARI scheduler harness helpers."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock
from urllib.error import URLError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_acme_interop as interop  # noqa: E402
import armor_acme_ari as ari  # noqa: E402

CERT_ID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"


class Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, limit=-1):
        return b"ok" if limit >= 2 else b"o"


class InteropTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.api_cert = self.root / "api.pem"
        self.api_cert.write_text("synthetic pinned root\n", encoding="ascii")
        self.leaf_cert = self.root / "leaf.pem"
        self.leaf_cert.write_text(
            "chain before\n"
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
            "chain after\n",
            encoding="ascii",
        )

    def test_config_enables_ari_with_one_day_threshold_and_short_check_interval(self):
        config = self.root / "onyx.toml"
        interop.write_config_for_threshold(
            config,
            irc_port=16667,
            tls_port=16668,
            metrics_port=16669,
            http_port=16670,
            api_port=16671,
            api_cert=self.api_cert,
            account_key=self.root / "account.pem",
            mode="http-01",
            renew_before_days=1,
            dns_hook=None,
            renewal_info=True,
            check_interval="2s",
        )
        text = config.read_text(encoding="ascii")
        self.assertIn("renew_before_days = 1\n", text)
        self.assertIn("renewal_info = true\n", text)
        self.assertIn('check_interval = "2s"\n', text)

    def test_past_window_post_uses_only_pinned_local_management_endpoint(self):
        opener = mock.Mock()
        opener.open.return_value = Response()
        context = mock.Mock()
        stdout, stderr = io.StringIO(), io.StringIO()
        start = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
        end = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
        with mock.patch.object(interop.ssl, "create_default_context", return_value=context) as make_context, \
                mock.patch.object(interop.urllib.request, "build_opener", return_value=opener) as build_opener, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            interop.set_pebble_renewal_window(self.api_cert, 14000, self.leaf_cert, start, end)

        make_context.assert_called_once_with(cafile=str(self.api_cert))
        self.assertEqual(len(build_opener.call_args.args), 2)
        self.assertIsInstance(build_opener.call_args.args[0], interop.urllib.request.ProxyHandler)
        self.assertIsInstance(build_opener.call_args.args[1], interop.urllib.request.HTTPSHandler)
        self.assertIs(build_opener.call_args.args[1]._context, context)
        request = opener.open.call_args.args[0]
        self.assertEqual(
            request.full_url,
            f"https://{interop.API_HOST}:14000/set-renewal-info/",
        )
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("User-agent"), "Armor-ACME-Interop/1")
        body = json.loads(request.data)
        self.assertEqual(body["Certificate"], interop.first_certificate_pem(self.leaf_cert))
        self.assertNotIn("PRIVATE KEY", body["Certificate"])
        self.assertEqual(json.loads(body["ARIResponse"]), {
            "suggestedWindow": {
                "start": "2026-12-21T08:00:00Z",
                "end": "2026-12-21T09:00:00Z",
            }
        })
        self.assertEqual(opener.open.call_args.kwargs, {"timeout": 3})
        self.assertEqual(stdout.getvalue() + stderr.getvalue(), "")

    def test_past_window_post_failure_hides_fixture_diagnostics(self):
        opener = mock.Mock()
        opener.open.side_effect = URLError("private URL and CertID marker")
        with mock.patch.object(interop.ssl, "create_default_context"), \
                mock.patch.object(interop.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(RuntimeError) as failure:
                interop.set_pebble_renewal_window(
                    self.api_cert,
                    14000,
                    self.leaf_cert,
                    datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc),
                    datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc),
                )
        self.assertEqual(str(failure.exception), "local Pebble renewal fixture request failed")

    def test_pebble_ari_count_uses_the_fixed_route_log(self):
        log = self.root / "pebble.log"
        log.write_text(
            f"GET /dir -> calling handler()\n{interop.ARI_ROUTE_LOG}\n{interop.ARI_ROUTE_LOG}\n",
            encoding="ascii",
        )
        self.assertEqual(interop.pebble_ari_read_count(log), 2)

    def test_local_cert_id_derivation_uses_the_read_only_ari_helper(self):
        with mock.patch.object(ari, "_leaf_info", return_value=(CERT_ID, None, None)) as leaf_info:
            self.assertEqual(interop.local_certificate_id("openssl", self.leaf_cert), CERT_ID)
        leaf_info.assert_called_once_with("openssl", self.leaf_cert)

    def test_cert_id_log_guard_uses_exact_ids_and_sensitive_markers(self):
        interop.check_no_cert_id_in_log(
            "certificate path cert.pem for example.test",
            (CERT_ID,),
            "daemon logged an ACME CertID",
        )
        with self.assertRaises(RuntimeError) as failure:
            interop.check_no_cert_id_in_log(
                f"event {CERT_ID}", (CERT_ID,), "daemon logged an ACME CertID"
            )
        self.assertEqual(str(failure.exception), "daemon logged an ACME CertID\n")
        for marker in ("renewalInfo/", "replaces"):
            with self.subTest(marker=marker), self.assertRaises(RuntimeError):
                interop.check_no_cert_id_in_log(f"event {marker}", (CERT_ID,), "private marker")

    def test_wait_for_log_count_and_timeout_messages_are_generic(self):
        log = self.root / "daemon.log"
        process = mock.Mock()
        process.poll.return_value = None
        log.write_text("acme renewal advisory accepted\n", encoding="ascii")
        self.assertIn(
            "acme renewal advisory accepted",
            interop.wait_for_log_count(log, process, "acme renewal advisory accepted", 1),
        )
        with self.assertRaisesRegex(RuntimeError, "timed out waiting for ACME scheduler evidence"):
            interop.wait_for_log_count(log, process, "private marker", 1, timeout=0)

    def test_leaf_expiry_reader_does_not_surface_openssl_diagnostics(self):
        success = subprocess.CompletedProcess(
            [], 0, b"notAfter=Dec 22 00:00:00 2026 GMT\n", b""
        )
        with mock.patch.object(interop.subprocess, "run", return_value=success):
            expiry = interop.certificate_not_after_unix("openssl", self.leaf_cert)
        self.assertGreater(expiry, 0)

        failed = subprocess.CompletedProcess([], 1, b"private key diagnostic", b"secret")
        with mock.patch.object(interop.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(RuntimeError, "could not read issued leaf expiry"):
                interop.certificate_not_after_unix("openssl", self.leaf_cert)

    def test_cli_help_exposes_opt_in_daemon_scheduler_check(self):
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", ["armor_acme_interop.py", "--help"]), \
                contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as exit_status:
                interop.main()
        self.assertEqual(exit_status.exception.code, 0)
        self.assertIn("--check-daemon-ari", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
