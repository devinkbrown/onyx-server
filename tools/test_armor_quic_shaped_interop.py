#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic loopback tests for armor_quic_shaped_interop.

Run with ``python3 -B tools/test_armor_quic_shaped_interop.py -v``.
"""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
import socket
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import armor_quic_shaped_interop as shaped  # noqa: E402


def encode_varint(value: int) -> bytes:
    if value < 64:
        return bytes((value,))
    if value < 16384:
        return (value | 0x4000).to_bytes(2, "big")
    raise ValueError("test varint is too large")


def initial_datagram(payload: bytes) -> bytes:
    return (
        b"\xc0\x00\x00\x00\x01"  # QUIC v1 Initial long header
        + b"\x00\x00"              # Empty destination and source connection IDs
        + b"\x00"                  # Empty Retry token
        + encode_varint(len(payload))
        + payload
    )


def retry_datagram(payload_bytes: int) -> bytes:
    return b"\xf0\x00\x00\x00\x01\x00\x00" + b"R" * payload_bytes


class ShapedInteropTests(unittest.TestCase):
    def test_case_matrix_covers_both_transports_and_three_profiles(self) -> None:
        self.assertEqual(
            (
                ("direct", False, False),
                ("direct", True, False),
                ("direct", True, True),
                ("retry", False, False),
                ("retry", True, False),
                ("retry", True, True),
            ),
            shaped.CASE_MATRIX,
        )

    def test_serialization_rounds_up_at_udp_payload_granularity(self) -> None:
        self.assertEqual(1_000_000_000, shaped.serialization_ns(1, 8))
        self.assertEqual(2_666_666_667, shaped.serialization_ns(1, 3))
        self.assertEqual(18_750_000, shaped.serialization_ns(1200, 512_000))
        with self.assertRaises(shaped.proof.HarnessFailure):
            shaped.serialization_ns(0, 512_000)

    def test_retry_observation_requirements_do_not_assume_exact_counts(self) -> None:
        shaped.check_transport_observation("direct", 0, 0)
        shaped.check_transport_observation("retry", 1, 1)
        shaped.check_transport_observation("retry", 4, 3)
        with self.assertRaises(shaped.proof.HarnessFailure):
            shaped.check_transport_observation("direct", 1, 0)
        with self.assertRaises(shaped.proof.HarnessFailure):
            shaped.check_transport_observation("retry", 1, 0)

    def test_full_duplex_shaper_adds_delay_and_preserves_fifo_payloads(self) -> None:
        with ExitStack() as cleanup:
            server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cleanup.callback(server.close)
            server.bind(("127.0.0.1", 0))
            server.settimeout(1.5)
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cleanup.callback(client.close)
            client.bind(("127.0.0.1", 0))
            client.settimeout(1.5)
            shaper = shaped.LoopbackShaper(server.getsockname()[1], shaped=True)
            cleanup.callback(shaper.stop)
            shaper.start()
            payloads = (b"A" * 1200, b"B" * 600, b"C" * 900)
            datagrams = tuple(initial_datagram(payload) for payload in payloads)
            first_send_ns = time.monotonic_ns()
            for datagram in datagrams:
                client.sendto(datagram, shaper.address)

            received: list[bytes] = []
            receive_times: list[int] = []
            source = None
            for _ in datagrams:
                payload, source = server.recvfrom(65535)
                receive_times.append(time.monotonic_ns())
                received.append(payload)
            self.assertEqual(datagrams, tuple(received))
            self.assertEqual(shaper.address, source)
            self.assertGreaterEqual(
                receive_times[0] - first_send_ns,
                shaped.PROPAGATION_NS + shaped.serialization_ns(len(datagrams[0]), shaped.UPLINK_BPS),
            )

            retry = retry_datagram(1200)
            server.sendto(retry, shaper.address)
            returned, reply_source = client.recvfrom(65535)
            return_ns = time.monotonic_ns()
            self.assertEqual(retry, returned)
            self.assertEqual(shaper.address, reply_source)
            self.assertGreaterEqual(
                return_ns - receive_times[-1],
                shaped.PROPAGATION_NS + shaped.serialization_ns(len(retry), shaped.DOWNLINK_BPS),
            )

            self.assertIsNotNone(shaper.first_client_initial_ns)
            self.assertEqual(3, shaper.stats["client_to_go"].rx_datagrams)
            self.assertEqual(3, shaper.stats["client_to_go"].tx_datagrams)
            self.assertEqual(1, shaper.stats["go_to_client"].rx_datagrams)
            self.assertEqual(1, shaper.stats["go_to_client"].tx_datagrams)

        for stats in shaper.stats.values():
            self.assertEqual(stats.rx_datagrams, stats.tx_datagrams)
            self.assertEqual(stats.rx_bytes, stats.tx_bytes)
            self.assertIsNotNone(stats.min_residence_ns)
            self.assertGreaterEqual(stats.min_residence_ns or 0, shaped.PROPAGATION_NS)
            self.assertTrue(stats.min_spacing_slack_ns is None or stats.min_spacing_slack_ns >= 0)
        self.assertEqual((0, 0), shaper.tails)


if __name__ == "__main__":
    unittest.main()
