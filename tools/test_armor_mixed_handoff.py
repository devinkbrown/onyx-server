#!/usr/bin/env python3
"""Deterministic tests for wait_same_listener failure telemetry."""

from __future__ import annotations

from pathlib import Path
import traceback
import unittest
from unittest import mock

import armor_mixed_handoff as handoff

PEER = "peer-secret /tmp/x"
PORT = 4321
LOG = Path("peer.log")


def process(code: int | None) -> mock.Mock:
    child = mock.Mock()
    child.poll.return_value = code
    return child


def run(child: mock.Mock, result=None, error: BaseException | None = None) -> None:
    patched = mock.patch.object(
        handoff.server, "wait_listening", return_value=result, side_effect=error)
    with patched:
        handoff.wait_same_listener(child, LOG, PORT, case="fixed-case", role="A")


class WaitSameListenerTests(unittest.TestCase):
    def failure(self, child: mock.Mock, result=None, error: BaseException | None = None) -> RuntimeError:
        with self.assertRaises(RuntimeError) as caught:
            run(child, result, error)
        child.poll.assert_called_once_with()
        exc = caught.exception
        rendered = "".join(traceback.format_exception(exc))
        message = str(exc)
        self.assertIn("case=fixed-case role=A", message)
        for text in (message, rendered):
            self.assertNotIn("peer-secret", text)
            self.assertNotIn("/tmp/x", text)
            self.assertNotIn("direct cause", text)
            self.assertNotIn("During handling", text)
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        return exc

    def test_exit(self) -> None:
        exc = self.failure(process(3), error=RuntimeError(PEER))
        self.assertIn("not ready (exit 3)", str(exc))
        self.assertTrue(exc.__suppress_context__)

    def test_signal(self) -> None:
        exc = self.failure(process(-15), error=RuntimeError(PEER))
        self.assertIn("signal SIGTERM", str(exc))

    def test_unknown_signal(self) -> None:
        exc = self.failure(process(-999), error=RuntimeError(PEER))
        self.assertIn("signal 999", str(exc))

    def test_timeout(self) -> None:
        exc = self.failure(process(None), error=RuntimeError(PEER))
        self.assertIn("timeout, still running", str(exc))

    def test_log_io_error_is_not_timeout(self) -> None:
        exc = self.failure(process(None), error=FileNotFoundError(PEER))
        self.assertIn("log I/O failure (still running)", str(exc))
        self.assertNotIn("timeout", str(exc))
        self.assertTrue(exc.__suppress_context__)

    def test_exit_after_ready(self) -> None:
        exc = self.failure(process(1), result=f"127.0.0.1:{PORT}")
        self.assertIn("peer exited after reporting listener (exit 1)", str(exc))

    def test_wrong_listener(self) -> None:
        exc = self.failure(process(None), result="127.0.0.1:1")
        self.assertIn("did not adopt the supervisor listener", str(exc))
        self.assertNotIn("127.0.0.1:1", str(exc))

    def test_success(self) -> None:
        child = process(None)
        run(child, result=f"127.0.0.1:{PORT}")
        child.poll.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
