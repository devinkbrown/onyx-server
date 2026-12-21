#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for Linux Helix WebTransport smoke metrics parsing."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_helix_webtransport_smoke as smoke


def metric_fixture(*, omit_tcp_other: bool = False) -> str:
    lines = ["# TYPE onyx_tls_handshake_group_total counter"]
    tls_groups = {
        "x25519mlkem768": 2,
        "x25519": 0,
        "secp256r1": 0,
        "other": 0,
    }
    for group, value in tls_groups.items():
        if omit_tcp_other and group == "other":
            continue
        lines.append(f'onyx_tls_handshake_group_total{{group="{group}"}} {value}')
    for group in smoke.TLS_GROUPS:
        lines.append(f'onyx_tls_resumed_handshake_group_total{{group="{group}"}} 0')
    for version in smoke.TLS_VERSIONS:
        lines.append(f'onyx_tls_resumptions_total{{version="{version}"}} 0')
    for outcome in smoke.EARLY_DATA_RESULTS:
        lines.append(f'onyx_tls_early_data_total{{result="{outcome}"}} 0')
    lines.extend((
        'onyx_quic_handshake_group_total{group="x25519mlkem768"} 1',
        'onyx_quic_handshake_group_total{group="x25519"} 0',
        'onyx_quic_resumed_handshake_group_total{group="x25519mlkem768"} 0',
        'onyx_quic_resumed_handshake_group_total{group="x25519"} 0',
        "onyx_quic_resumptions_total 0",
        "onyx_quic_early_data_accepted_total 0",
        "onyx_quic_early_data_rejected_total 0",
    ))
    return "\n".join(lines) + "\n"


class PrometheusParsingTests(unittest.TestCase):
    def test_fixed_tcp_and_quic_series_parse_independently(self) -> None:
        state = smoke.metrics_state(smoke.parse_prometheus(metric_fixture()))
        self.assertTrue(smoke.validate_metrics_state(state, expected_tcp_full=2, expected_quic_full=1))
        self.assertEqual(state.tcp_full["x25519mlkem768"], 2)
        self.assertEqual(state.quic_full["x25519mlkem768"], 1)

    def test_duplicate_label_names_are_rejected(self) -> None:
        with self.assertRaises(smoke.FixtureFailure):
            smoke.parse_prometheus('onyx_tls_handshake_group_total{group="x25519",group="other"} 0\n')

    def test_duplicate_series_are_rejected(self) -> None:
        with self.assertRaises(smoke.FixtureFailure):
            smoke.parse_prometheus(
                'onyx_tls_handshake_group_total{group="x25519"} 0\n'
                'onyx_tls_handshake_group_total{group="x25519"} 0\n'
            )

    def test_missing_fixed_group_label_is_rejected(self) -> None:
        samples = smoke.parse_prometheus(metric_fixture(omit_tcp_other=True))
        with self.assertRaises(smoke.FixtureFailure):
            smoke.metrics_state(samples)

    def test_unexpected_labels_are_rejected(self) -> None:
        with self.assertRaises(smoke.FixtureFailure):
            smoke.labeled_counter_series(
                {("counter", (("group", "x25519"), ("node", "fixture"))): 0.0},
                "counter",
                "group",
                ("x25519",),
            )

    def test_quoted_label_escapes_are_parsed(self) -> None:
        samples = smoke.parse_prometheus(r'metric{value="quote\"comma,tail",path="x\\y"} 2.5' + "\n")
        self.assertEqual(samples[("metric", (("path", "x\\y"), ("value", 'quote"comma,tail')))], 2.5)


if __name__ == "__main__":
    unittest.main()
