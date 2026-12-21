#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Deterministic supervisor checks for late exits and uncertain shutdown."""
from contextlib import ExitStack
from io import BytesIO
import signal
import socket
import subprocess
import unittest
from unittest.mock import Mock, patch

import armor_custody_interop as custody
import armor_custody_service as service


class Drain(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.peer = stack.enter_context(right)
        self.child = Mock(stdout=BytesIO(), stderr=BytesIO(), stdin=None)
        self.child.poll.return_value = 0
        self.controller = service.AdmissionControl(self.child, stack.enter_context(left), 1, 1)
        self.controller.next_ordinal = 2
        self.controller.results = {1: service.CANCELLED}
        stack.callback(self.controller.close)
        self.now = 0.0
        clock = stack.enter_context(patch.object(service, "time"))
        clock.monotonic.side_effect = lambda: self.now

    def finish(self):
        return self.controller.finish(failed=False, drain_timeout_ms=20)

    def assert_terminal(self):
        for options in ({}, {"drain_timeout_ms": 20}):
            with self.assertRaisesRegex(custody.HarnessFailure, "terminal"):
                self.controller.finish(**options)

    def test_timely_exit_requires_hangup(self):
        self.peer.close()
        self.child.wait.return_value = 0
        self.assertEqual(self.finish(), {1: service.CANCELLED})
        self.child.kill.assert_not_called()
        self.assert_terminal()

    def test_late_normal_exit_cannot_be_reclassified_by_retry(self):
        def late_exit(*, timeout):
            self.assertAlmostEqual(timeout, 0.020)
            self.now += 0.200
            return 0

        self.peer.close()
        self.child.wait.side_effect = late_exit
        with self.assertRaises(service.LateDrainExit):
            self.finish()
        self.assert_terminal()
        self.child.kill.assert_not_called()

    def test_forced_stop_requires_observed_signal_and_no_output(self):
        self.peer.close()
        self.child.wait.side_effect = [subprocess.TimeoutExpired("fixture", 0.02), -signal.SIGKILL]
        with self.assertRaises(service.DrainTimeout):
            self.finish()
        self.child.kill.assert_called_once()
        self.child.wait.assert_called_with(timeout=service.REAP_TIMEOUT)
        self.assert_terminal()

    def test_no_reap_cannot_count_as_a_completed_stop(self):
        self.peer.close()
        self.child.wait.side_effect = subprocess.TimeoutExpired("fixture", 0.02)
        with self.assertRaises(service.ExitUnconfirmed):
            self.finish()
        self.child.kill.assert_called_once()
        self.assert_terminal()

    def test_normal_exit_racing_with_kill_is_not_confirmed_forced_stop(self):
        self.peer.close()
        self.child.wait.side_effect = [subprocess.TimeoutExpired("fixture", 0.02), 0]
        with self.assertRaises(service.LateDrainExit):
            self.finish()
        self.assert_terminal()

    def test_untimely_output_is_rejected_and_not_disclosed(self):
        self.peer.close()
        self.child.stderr = BytesIO(b"fixture-marker")
        self.child.wait.side_effect = [subprocess.TimeoutExpired("fixture", 0.02), -signal.SIGKILL]
        with self.assertRaises(custody.HarnessFailure) as failure:
            self.finish()
        self.assertIs(type(failure.exception), custody.HarnessFailure)
        self.assertNotIn("fixture-marker", str(failure.exception))

    def test_empty_packet_before_close_cannot_arm_grace(self):
        self.peer.send(b"")
        with self.assertRaisesRegex(custody.HarnessFailure, "did not close"):
            self.finish()
        self.child.wait.assert_not_called()
        self.child.kill.assert_not_called()

    def test_extra_receipt_cannot_arm_grace(self):
        self.peer.send(b"AR01" + (1).to_bytes(4, "big") + bytes([service.CANCELLED]))
        self.peer.close()
        with self.assertRaisesRegex(custody.HarnessFailure, "trailing"):
            self.finish()
        self.child.wait.assert_not_called()
        self.child.kill.assert_not_called()

    def test_missing_final_receipt_cannot_arm_grace(self):
        self.controller.active.add(1)
        self.controller.results.clear()
        self.peer.close()
        with self.assertRaisesRegex(custody.HarnessFailure, "closed before"):
            self.finish()
        self.child.wait.assert_not_called()
        self.child.kill.assert_not_called()
        self.assert_terminal()

    def test_budget_validation_precedes_control_io(self):
        for value in (0, -1, 30_001, True, 1.5):
            with self.subTest(budget=value), self.assertRaisesRegex(custody.HarnessFailure, "budget"):
                self.controller.finish(drain_timeout_ms=value)
        self.child.wait.assert_not_called()
        self.child.kill.assert_not_called()


class ServiceDiagnostics(unittest.TestCase):
    def test_site_identifies_the_check_without_repeating_child_data(self):
        marker = "private-fixture-path"
        with patch.object(service, "recv_packet", side_effect=OSError(marker)):
            try:
                service.recv_result(Mock())
            except OSError as exc:
                self.assertRegex(service.failure_site(exc), r"^recv_result:[1-9][0-9]*$")
            else:
                self.fail("expected the simulated receive failure")
        self.assertEqual(service.failure_site(custody.HarnessFailure(marker)), "unknown")


if __name__ == "__main__":
    unittest.main()
