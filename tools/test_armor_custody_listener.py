#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the supervisor's evidence independently of a successful TLS run."""
from contextlib import ExitStack
import os
import socket
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import armor_custody_interop as custody
import armor_custody_listener as shared
import armor_custody_service_listener as exercise


class ListenerChecks(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.listener = shared.create_listener(self.stack)
        self.address = "127.0.0.1:" + str(self.listener.getsockname()[1])
        self.confirmation = f"ACCEPTED {self.address}\n".encode()

    def worker(self, message):
        worker = self.stack.enter_context(subprocess.Popen(
            [sys.executable, "-c", "import os, sys; os.write(1, sys.argv[1].encode())",
             message.decode()], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ))
        self.listener.acceptor = worker
        return 1, worker, self.address, b""

    def test_exact_confirmation_leaves_later_receipt_for_tls_checks(self):
        info = self.worker(self.confirmation + b"PASS\n")
        shared.wait_accepted(self.listener, info)
        self.assertIsNone(self.listener.acceptor)
        self.assertEqual(info[1].communicate(timeout=2), (b"PASS\n", b""))

    def test_incomplete_or_wrong_confirmation_reaps_before_replacement(self):
        for data in (b"", self.confirmation[:-1], b"ACCEPTED 127.0.0.1:0\n", b"LISTENING\n"):
            with self.subTest(data=data):
                info = self.worker(data)
                with self.assertRaises(custody.HarnessFailure):
                    shared.wait_accepted(self.listener, info)
                self.assertIsNotNone(info[1].returncode)

    def test_wrong_worker_cannot_release_another_acceptor(self):
        first = self.worker(self.confirmation)
        current = self.worker(self.confirmation)
        with self.assertRaises(custody.HarnessFailure):
            shared.wait_accepted(self.listener, first)
        self.assertIs(self.listener.acceptor, current[1])
        shared.wait_accepted(self.listener, current)

    def test_startup_time_cannot_mask_a_short_accept_timeout(self):
        now = 0

        def start(*args):
            nonlocal now
            now += 2
            return None, None, None

        def finish(*args, **kwargs):
            nonlocal now
            now += 9

        with (patch.object(exercise, "time", SimpleNamespace(monotonic=lambda: now)),
              patch.object(exercise, "fixture_worker", start),
              patch.object(exercise, "exact_exit", finish),
              self.assertRaisesRegex(custody.HarnessFailure, "too early")):
            exercise.accept_timeout(None, None, None, b"")

    def test_parse_refusal_detects_an_empty_packet(self):
        def contact(stack, args, identity, listener, signer_fd, *rest):
            with socket.socket(fileno=os.dup(signer_fd)) as channel:
                channel.send(b"")

        with (patch.object(exercise, "parse_refusal", contact),
              patch.object(exercise, "socket_refusal"),
              self.assertRaisesRegex(custody.HarnessFailure, "contacted a signer")):
            exercise.invalid_cli(self.stack, None, None, self.listener)

    def test_refusal_must_preserve_the_actual_datagram_descriptor(self):
        def child(stack, command, fds):
            channel = stack.enter_context(socket.socket(fileno=os.dup(fds[0])))

            def communicate(timeout):
                self.assertEqual(channel.recv(32), b"READY")
                channel.sendall(b"\x01\x06")
                channel.close()
                with socket.socket(fileno=os.dup(fds[1])) as candidate:
                    if candidate.type == socket.SOCK_DGRAM:
                        candidate.setblocking(True)
                return b"", b"armor_custody_server: InvalidInheritedListener\n"

            return SimpleNamespace(returncode=1, communicate=communicate)

        args = SimpleNamespace(qemu=None, server="unused")
        identity = SimpleNamespace(scheme="mldsa65", ca={"der": "unused"}, leaf="unused")
        with (patch.object(exercise, "parse_refusal"),
              patch.object(exercise, "ready_packet", return_value=b"READY"),
              patch.object(exercise.batch, "child", child),
              self.assertRaisesRegex(custody.HarnessFailure, "wrong listener socket type: worker changed")):
            exercise.invalid_cli(self.stack, args, identity, self.listener)


if __name__ == "__main__":
    unittest.main()
