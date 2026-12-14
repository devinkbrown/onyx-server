#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator-facing metrics compatibility and false-green regressions."""
import contextlib
import importlib.util
import io
import pathlib
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("mesh_health_smoke", pathlib.Path(__file__).with_name("mesh_health_smoke.py"))
health = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(health)

HEALTHY = """onyx_s2s_links_active 1
onyx_s2s_tcp_active 1
onyx_mesh_peers_up 1
onyx_mesh_partitioned 0
"""
POLICY = """onyx_cloak_anon_rotation_interval_seconds 2592000
onyx_cloak_account_enabled 1
"""


def diagnostics(counts=None):
    counts = counts or {}
    return "".join(
        f'{health.DIAGNOSTIC_METRIC}{{event="{event}",registered="{registered}"}} {counts.get((event, registered), 0)}\n'
        for event in health.DIAGNOSTIC_EVENTS for registered in ("false", "true")
    )


class HealthTests(unittest.TestCase):
    def test_old_binaries_still_pass_without_optional_observability(self):
        for body in (HEALTHY, "onyx_mesh_peers_up 1\nonyx_mesh_partitioned 0\n",
                     "onyx_s2s_links_active 0\nonyx_mesh_peers_up 1\nonyx_mesh_partitioned 0\n"):
            with self.subTest(body=body):
                ok, message = health.check_metrics("node", body)
                self.assertTrue(ok, message)
                self.assertNotIn("cloak", message)
                self.assertNotIn("errors_total", message)

    def test_runtime_policy_is_human_readable_and_zero_means_disabled(self):
        for seconds, expected in ((2592000, "30d"), (1209600, "14d"), (3600, "3600s"), (0, "disabled")):
            with self.subTest(seconds=seconds):
                body = HEALTHY + POLICY.replace("2592000", str(seconds))
                ok, message = health.check_metrics("node", body)
                self.assertTrue(ok, message)
                self.assertIn("anon_cloak_rotation=" + expected, message)
                self.assertIn("account_cloak=on", message)

    def test_cumulative_handshake_rejections_do_not_become_registered_failures(self):
        body = HEALTHY + POLICY + diagnostics({("tls_error", "false"): 900, ("recv_error", "true"): 2})
        ok, message = health.check_metrics("node", body)
        self.assertTrue(ok, message)
        self.assertIn("pre_registration_tls_errors_total=900", message)
        self.assertIn(" registered_tls_errors_total=0", message)
        self.assertIn("registered_recv_errors_total=2", message)

    def test_policy_and_error_context_remain_visible_during_a_partition(self):
        body = HEALTHY.replace("partitioned 0", "partitioned 1") + POLICY + diagnostics({("tls_error", "true"): 3})
        ok, message = health.check_metrics("node", body)
        self.assertFalse(ok)
        self.assertIn("partitioned", message)
        self.assertIn("anon_cloak_rotation=30d", message)
        self.assertIn(" registered_tls_errors_total=3", message)

    def test_unknown_future_events_are_not_echoed_and_labels_can_be_reordered(self):
        body = HEALTHY + diagnostics()
        body = body.replace('event="tls_error",registered="true"', 'registered="true",event="tls_error"')
        body += f'{health.DIAGNOSTIC_METRIC}{{event="future_tls13_event",registered="true"}} 7\n'
        ok, message = health.check_metrics("node", body)
        self.assertTrue(ok, message)
        self.assertNotIn("future_tls13", message)

    def test_leading_whitespace_does_not_hide_advertised_samples(self):
        body = "\n".join(" \t" + line for line in (HEALTHY + POLICY + diagnostics()).splitlines()) + "\n"
        ok, message = health.check_metrics("node", body)
        self.assertTrue(ok, message)
        self.assertIn("anon_cloak_rotation=30d", message)
        self.assertIn("registered_tls_errors_total=0", message)
        self.assertFalse(health.check_metrics("node", HEALTHY + " \tonyx_s2s_links_active bad value\n")[0])

    def test_invalid_or_incomplete_advertised_policy_cannot_look_healthy(self):
        for policy in (POLICY.replace("2592000", "NaN"), POLICY.replace("2592000", "1e999"),
                       POLICY.replace("2592000", "-1"), POLICY.replace("2592000", "31536001"),
                       POLICY.replace("2592000", "2.5"), POLICY.replace("enabled 1", "enabled 2"),
                       POLICY.splitlines()[0] + "\n", POLICY + POLICY,
                       "onyx_cloak_anon_rotation_interval_seconds bad value\nonyx_cloak_account_enabled bad value\n"):
            with self.subTest(policy=policy):
                ok, message = health.check_metrics("node", HEALTHY + policy)
                self.assertFalse(ok, message)

    def test_invalid_diagnostics_do_not_echo_payloads_or_silently_assume_zero(self):
        valid = diagnostics()
        canary = "SECRET_PAYLOAD_MUST_NOT_BE_PRINTED"
        for suffix in (valid.replace('registered="false"', 'registered="maybe"', 1),
                       valid.replace("} 0", "} -1", 1), valid.replace("} 0", "} 18446744073709551616", 1),
                       valid + valid.splitlines()[0] + "\n", "\n".join(valid.splitlines()[1:]) + "\n",
                       valid.replace('registered="false"', f'registered="false",extra="{canary}"', 1),
                       valid.replace('event="tls_error"', f'event="tls_error",{canary}', 1),
                       f"{health.DIAGNOSTIC_METRIC} bad value\n",
                       f"{health.DIAGNOSTIC_METRIC}\n"):
            with self.subTest(suffix=suffix):
                ok, message = health.check_metrics("node", HEALTHY + suffix)
                self.assertFalse(ok, message)
                self.assertNotIn(canary, message)

    def test_mesh_inconsistencies_and_nonfinite_values_fail(self):
        for body in (HEALTHY.replace("peers_up 1", "peers_up 0"), HEALTHY.replace("tcp_active 1", "tcp_active 0"),
                     HEALTHY.replace("onyx_s2s_tcp_active 1\n", "").replace("peers_up 1", "peers_up 0"),
                     HEALTHY.replace("onyx_s2s_links_active 1\n", ""),
                     HEALTHY.replace("links_active 1", "links_active 0"), HEALTHY.replace("partitioned 0", "partitioned 1"),
                     HEALTHY.replace("links_active 1", "links_active 1e999"),
                     HEALTHY.replace("links_active 1", "links_active bad"), HEALTHY + "onyx_s2s_links_active 1\n",
                     HEALTHY + "onyx_s2s_links_active bad value\n",
                     HEALTHY.replace("links_active 1", 'links_active{extra="canary"} 1')):
            with self.subTest(body=body):
                self.assertFalse(health.check_metrics("node", body)[0])

    def test_http_and_ssh_paths_apply_same_policy_and_diagnostic_checks(self):
        body = HEALTHY + POLICY + diagnostics()
        with mock.patch.object(health, "fetch_http", return_value=body), mock.patch.object(health, "fetch_ssh", return_value=body):
            self.assertEqual(health.check_node("local")[1].split(": ", 1)[1],
                             health.check_ssh_peer("peer")[1].split(": ", 1)[1])
        with mock.patch.object(health, "fetch_http", return_value=HEALTHY + "onyx_cloak_account_enabled 1\n"):
            self.assertFalse(health.check_node("local")[0])

    def test_cli_status_fails_if_any_requested_node_is_unhealthy(self):
        with mock.patch.dict(health.os.environ, {"MESH_SSH_PEER": "peer"}), \
             mock.patch.object(health, "fetch_http", return_value=HEALTHY + POLICY), \
             mock.patch.object(health, "fetch_ssh", return_value=HEALTHY.replace("partitioned 0", "partitioned 1")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, health.main(["mesh_health_smoke.py", "local"]))
        self.assertIn("anon_cloak_rotation=30d", output.getvalue())
        self.assertIn("partitioned", output.getvalue())

    def test_help_and_unknown_options_never_contact_a_node(self):
        with mock.patch.dict(health.os.environ, {"MESH_SSH_PEER": "peer"}), \
             mock.patch.object(health, "fetch_http") as http, mock.patch.object(health, "fetch_ssh") as ssh, \
             contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, health.main(["mesh_health_smoke.py", "--help"]))
            self.assertEqual(2, health.main(["mesh_health_smoke.py", "--unknown"]))
            http.assert_not_called()
            ssh.assert_not_called()
        self.assertIn("not rates or unique disconnects", output.getvalue())

    def test_invalid_url_is_reported_as_a_fetch_failure(self):
        ok, message = health.check_node("not-a-url")
        self.assertFalse(ok)
        self.assertIn("fetch failed", message)

    def test_crlf_metrics_responses_parse_cleanly(self):
        body = (HEALTHY + POLICY + diagnostics({("tls_error", "true"): 1})).replace("\n", "\r\n")
        ok, message = health.check_metrics("node", body)
        self.assertTrue(ok, message)
        self.assertIn("links_active=1.0", message)
        self.assertIn("anon_cloak_rotation=30d", message)
        self.assertIn("registered_tls_errors_total=1", message)

    def test_fetch_http_rejects_non_http_schemes_and_bounds_response_size(self):
        with mock.patch.object(health.urllib.request, "urlopen") as urlopen:
            for bad in ("file:///etc/passwd", "ftp://127.0.0.1/metrics", "http:///metrics", "not-a-url"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        health.fetch_http(bad)
            urlopen.assert_not_called()

        class FakeResp:
            def __init__(self, payload: bytes) -> None:
                self.payload = payload
                self.requested: int | None = None

            def read(self, n: int = -1) -> bytes:
                self.requested = n
                return self.payload[:n] if n >= 0 else self.payload

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        ok_resp = FakeResp(b"onyx_mesh_peers_up 1\n")
        with mock.patch.object(health.urllib.request, "urlopen", return_value=ok_resp):
            self.assertEqual(health.fetch_http("http://127.0.0.1:9130/metrics", max_bytes=64), "onyx_mesh_peers_up 1\n")
        self.assertEqual(ok_resp.requested, 65)

        big_resp = FakeResp(b"x" * 100)
        with mock.patch.object(health.urllib.request, "urlopen", return_value=big_resp):
            with self.assertRaises(ValueError):
                health.fetch_http("https://127.0.0.1:9130/metrics", max_bytes=64)
        self.assertEqual(big_resp.requested, 65)

    def test_fetch_ssh_terminates_options_before_peer(self):
        fake_proc = mock.Mock(returncode=0, stdout=HEALTHY, stderr="")
        with mock.patch.object(health.subprocess, "run", return_value=fake_proc) as run:
            out = health.fetch_ssh("-oProxyCommand=id", "http://127.0.0.1:9130/metrics")
        self.assertEqual(out, HEALTHY)
        cmd = run.call_args.args[0]
        sep = cmd.index("--")
        self.assertEqual(cmd[sep + 1], "-oProxyCommand=id")


if __name__ == "__main__":
    unittest.main()
