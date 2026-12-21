#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Require exact local activation receipts during supervised checkpoint recovery."""
from io import BytesIO
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import armor_custody_interop as custody
import armor_custody_service as service


class Checkpoint(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(qemu=None, signer=Path("signer"))
        self.identity = SimpleNamespace(scheme="mldsa65", ca={"der": Path("issuer")},
                                        leaf=Path("leaf"), key=b"stdin-only-fixture")
        self.launch = self.args, self.identity, Path("state"), (Path("signed-list"), 7)
        # Only the framing is relevant here. The real verifier checks the
        # complete issuer encoding and signature in the loopback exercise.
        self.record = b"AMCF\x01" + bytes(153)

    def test_public_checkpoint_and_schedule_are_explicit(self):
        command = service._signer_command(
            self.args, self.identity, 4, 2, *self.launch[2:],
            bootstrap=False, checkpoint=self.record, schedule=("--refresh-timeout-ms", 900),
            refresh=(Path("update"), 8),
        )
        self.assertEqual(command, [
            "signer", "--admit", "4", "2", "--refresh-timeout-ms", "900",
            "mldsa65", "issuer", "leaf", "--crl", "signed-list", "7",
            "--crl-state", "state", "--crl-checkpoint", self.record.hex(),
            "--refresh-crl", "update", "8",
        ])

    def test_bad_frames_stop_before_process_creation(self):
        with patch.object(service.subprocess, "Popen") as launch:
            for candidate in (b"", self.record[:-1], self.record + b"x", bytes(158),
                              b"AMCF\x02" + bytes(153), bytearray(self.record)):
                with self.subTest(length=len(candidate)), self.assertRaises(custody.HarnessFailure):
                    service.AdmissionControl.start(*self.launch, 1, checkpoint=candidate)
            launch.assert_not_called()

    def test_witness_closed_on_configuration_and_spawn_failure(self):
        for count, error in ((0, custody.HarnessFailure), (1, OSError)):
            endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with self.subTest(count=count), endpoint, peer, patch.object(
                service.subprocess, "Popen", side_effect=OSError("fixture launch failure"),
            ) as launch:
                with self.assertRaises(error):
                    service.AdmissionControl.start(*self.launch, count, witness=endpoint)
                self.assertEqual(launch.call_count, count)
                self.assertEqual(endpoint.fileno(), -1)
                peer.settimeout(1)
                self.assertEqual(peer.recv(1), b"")

    def test_only_control_and_witness_passed_and_supervisor_copy_closed(self):
        endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

        def launch(command, *, pass_fds, close_fds, **kwargs):
            control_fd, witness_fd = pass_fds
            self.assertTrue(close_fds)
            self.assertEqual(witness_fd, endpoint.fileno())
            self.assertNotEqual(control_fd, witness_fd)
            self.assertEqual(command[1:9], [
                "--admit", str(control_fd), "1", "--refresh-timeout-ms", "900",
                "--witness-fd", str(witness_fd), "mldsa65",
            ])
            with socket.fromfd(control_fd, socket.AF_UNIX, socket.SOCK_SEQPACKET) as child:
                child.send(b"AV01\0\0\0\1\1")
            return Mock(stdin=BytesIO(), stdout=BytesIO(), stderr=BytesIO())

        with endpoint, peer, patch.object(service.subprocess, "Popen", side_effect=launch):
            with service.AdmissionControl.start(
                *self.launch, 1, witness=endpoint, refresh=(Path("update"), 8),
                refresh_timeout_ms=900,
            ):
                self.assertEqual(endpoint.fileno(), -1)
                peer.settimeout(1)
                self.assertEqual(peer.recv(1), b"")

    def refusal(self, *, packet=None, status=1, out=b"", err=b"armor_custody_signer: failed\n"):
        def child(stack, command, fds, *, private):
            self.assertTrue(private)
            self.assertEqual(command[-4:], ["--bootstrap-crl-state", "state",
                                            "--crl-checkpoint", self.record.hex()])
            if packet is not None:
                with socket.fromfd(fds[0], socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
                    peer.send(packet)
            process = Mock(stdin=BytesIO(), stdout=BytesIO(out), stderr=BytesIO(err))
            process.wait.return_value = status
            return process

        with patch.object(service.batch, "child", side_effect=child):
            service.refuse_activation(*self.launch, checkpoint=self.record, bootstrap=True)

    def test_controlled_refusal(self):
        self.refusal()

    def test_activation_or_unexpected_packet_cannot_count_as_refusal(self):
        for packet in (b"AV01\0\0\0\1\1", b"x", bytes(10)):
            with self.subTest(size=len(packet)), self.assertRaises(custody.HarnessFailure):
                self.refusal(packet=packet)

    def test_crash_success_or_diagnostic_mismatch_is_not_a_refusal(self):
        for values in (dict(status=-9), dict(status=0), dict(err=b""), dict(out=b"unexpected"),
                       dict(err=b"unexpected")):
            with self.subTest(values=values), self.assertRaises(custody.HarnessFailure):
                self.refusal(**values)


if __name__ == "__main__":
    unittest.main()
