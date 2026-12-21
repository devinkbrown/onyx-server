#!/usr/bin/env python3
"""Synthetic bounds and selection-shape checks for ECH/SVCB provision input."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_ech_provision_interop as interop


def framed_records(data: bytes) -> list[bytes]:
    records: list[bytes] = []
    cursor = 0
    while cursor < len(data):
        if len(data) - cursor < 2:
            raise ValueError("truncated frame length")
        length = int.from_bytes(data[cursor : cursor + 2], "big")
        cursor += 2
        if length == 0 or length > len(data) - cursor:
            raise ValueError("invalid frame size")
        records.append(data[cursor : cursor + length])
        cursor += length
    return records


def decode_rdata(data: bytes) -> tuple[int, str, dict[int, bytes]]:
    if len(data) < 3:
        raise ValueError("short RDATA")
    priority = int.from_bytes(data[:2], "big")
    cursor = 2
    labels: list[str] = []
    while True:
        if cursor >= len(data):
            raise ValueError("unterminated target name")
        length = data[cursor]
        cursor += 1
        if length == 0:
            break
        if length > 63 or length > len(data) - cursor:
            raise ValueError("invalid target label")
        labels.append(data[cursor : cursor + length].decode("ascii"))
        cursor += length
    params: dict[int, bytes] = {}
    while cursor < len(data):
        if len(data) - cursor < 4:
            raise ValueError("truncated SvcParam header")
        key = int.from_bytes(data[cursor : cursor + 2], "big")
        length = int.from_bytes(data[cursor + 2 : cursor + 4], "big")
        cursor += 4
        if key in params or length > len(data) - cursor:
            raise ValueError("invalid SvcParam length or duplicate key")
        params[key] = data[cursor : cursor + length]
        cursor += length
    return priority, ".".join(labels), params


class ProvisionSVCBInputTests(unittest.TestCase):
    def test_u16_framing_and_usable_service_record(self) -> None:
        port = 31_337
        ech_list = b"\xfe\x0d\x00\x07fakeECH"
        data = interop.svcb_rdata_list(port, ech_list)
        records = framed_records(data)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(len(record) <= 0xFFFF for record in records))

        decoy = decode_rdata(records[0])
        usable = decode_rdata(records[1])
        self.assertEqual((decoy[0], decoy[1]), (1, "alternate.test"))
        self.assertEqual(decoy[2][0], b"\x00\x01\x00\x63")
        self.assertEqual(decoy[2][1], b"\x02h3")
        self.assertEqual((usable[0], usable[1]), (2, "alternate.test"))
        self.assertEqual(usable[2][1], b"\x03irc")
        self.assertEqual(int.from_bytes(usable[2][3], "big"), port)
        self.assertEqual(usable[2][5], ech_list)

    def test_stale_fixture_never_supplies_current_config_in_decoy(self) -> None:
        old_config = b"old-config-list"
        new_config = b"new-config-list"
        records = framed_records(interop.svcb_rdata_list(8443, old_config))
        decoded = [decode_rdata(record) for record in records]
        self.assertEqual([record[2][5] for record in decoded], [old_config, old_config])
        self.assertNotIn(new_config, b"".join(records))

    def test_mismatched_port_is_visible_and_incompatible_decoy_stays_ineligible(self) -> None:
        requested_port = 443
        listener_port = 24_680
        records = [decode_rdata(record) for record in framed_records(
            interop.svcb_rdata_list(listener_port, b"ech")
        )]
        decoy, usable = records
        self.assertNotEqual(int.from_bytes(usable[2][3], "big"), requested_port)
        self.assertEqual(int.from_bytes(usable[2][3], "big"), listener_port)
        self.assertEqual(decoy[2][1], b"\x02h3")
        self.assertEqual(decoy[2][0], b"\x00\x01\x00\x63")

    def test_u16_record_and_authenticated_rrset_total_limits(self) -> None:
        with self.assertRaises(RuntimeError):
            interop.svcb_rdata(2, "alternate.test", ((5, b"x" * 0xFFFF),))
        with self.assertRaises(RuntimeError):
            interop.svcb_rdata_list(12_345, b"x" * 32_750)


if __name__ == "__main__":
    unittest.main()
