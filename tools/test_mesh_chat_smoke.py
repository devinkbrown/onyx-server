#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression checks for supplementary mesh chat acceptance."""

import contextlib
import importlib.util
import io
import os
import pathlib
import ssl
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import mesh_chat_smoke as chat


class MeshChatSmokeTests(unittest.TestCase):
    def run_guest(self, a: str, b: str) -> tuple[int, str]:
        stderr = io.StringIO()
        with (
            mock.patch.multiple(chat, SASL_USER="", SASL_PASS="", REQUIRE_SASL=False),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            return chat.main(["mesh_chat_smoke.py", a, b]), stderr.getvalue()

    def test_equal_endpoints_stop_before_connecting(self):
        with mock.patch.object(chat.IrcClient, "connect") as connect:
            result, stderr = self.run_guest("node.local:6667", "NODE.local.:6667")
        self.assertEqual(result, 2)
        self.assertIn("same host and port", stderr)
        connect.assert_not_called()

    def test_aliased_welcomes_stop_before_sending_chat(self):
        def register(client, *, timeout):
            origin = "Node.SMOKE.local." if client.label == "A" else "node.smoke.local"
            client._handle(f"@time=marker :{origin} 001 {client.nick} :Welcome")
            client._handle(f":{client.nick}!user@host JOIN :{chat.CHANNEL}")

        with (
            mock.patch.object(chat.IrcClient, "connect", register),
            mock.patch.object(chat.IrcClient, "_send"),
            mock.patch.object(chat.IrcClient, "send_privmsg") as send,
        ):
            result, stderr = self.run_guest("127.0.0.1:6667", "localhost:6667")
        self.assertEqual(result, 1)
        self.assertIn("same IRC server", stderr)
        send.assert_not_called()

    def test_sasl_mode_rejects_welcome_until_authentication_succeeds(self):
        client = chat.IrcClient("A", "localhost", 6667, use_tls=True, nick="nick",
                                sasl_user="account", sasl_pass="fixture-password", use_sasl=True)
        with mock.patch.object(client, "_send") as send:
            client._handle(":node.smoke.local 001 nick :Welcome")
        self.assertIsNone(client.server_name)
        self.assertEqual(client.last_err, "server welcomed client before SASL success")
        send.assert_not_called()

    def test_insecure_tls_defaults_to_false_when_env_unset(self):
        env = {k: v for k, v in os.environ.items() if k != "MESH_SMOKE_INSECURE_TLS"}
        spec = importlib.util.spec_from_file_location(
            "mesh_chat_smoke_fresh",
            pathlib.Path(__file__).with_name("mesh_chat_smoke.py"),
        )
        fresh = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, env, clear=True):
            spec.loader.exec_module(fresh)
        self.assertIs(fresh.INSECURE_TLS, False)

    def test_parse_endpoint_rejects_empty_host_and_out_of_range_ports(self):
        self.assertEqual(chat.parse_endpoint("node.example:1"), ("node.example", 1))
        self.assertEqual(chat.parse_endpoint("node.example:65535"), ("node.example", 65535))
        self.assertEqual(chat.parse_endpoint("[::1]:6697"), ("::1", 6697))
        for bad in ("", ":6667", " :6667", "[]:6667", "[::1]", "h:0", "h:-1", "h:65536", "h:70000", "h:99999", "h:abc", "noport"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    chat.parse_endpoint(bad)

    def test_wait_until_drains_ssl_pending_records_without_stalling_on_select(self):
        client = chat.IrcClient("A", "localhost", 6697, use_tls=True, nick="nick",
                                sasl_user="", sasl_pass="", use_sasl=False)
        records = [
            b":node.a 001 nick :Welcome\r\n",
            b":nick!u@h JOIN :#root\r\n",
        ]
        sock = mock.create_autospec(ssl.SSLSocket, instance=True)
        sock.pending.side_effect = lambda: len(records[0]) if records else 0
        sock.recv.side_effect = lambda _n: records.pop(0) if records else b""
        client.sock = sock

        with (
            mock.patch.object(client, "_send"),
            mock.patch.object(chat.select, "select") as mock_select,
        ):
            ok = chat.wait_until(
                [client],
                lambda: client.server_name is not None and client.joined,
                time.monotonic() + 5.0,
            )
        self.assertTrue(ok)
        self.assertEqual(client.server_name, "node.a")
        self.assertTrue(client.joined)
        mock_select.assert_not_called()

        # Also verify multi-record delivery after one select() wakeup: record 2 stays in pending()
        # while the raw fd is no longer readable.
        client2 = chat.IrcClient("B", "localhost", 6697, use_tls=True, nick="nick2",
                                 sasl_user="", sasl_pass="", use_sasl=False)
        frames = [
            b":node.b 001 nick2 :Welcome\r\n",
            b":nick2!u@h JOIN :#root\r\n",
        ]
        pending_count = [0]

        def fake_recv(_n: int) -> bytes:
            data = frames.pop(0)
            pending_count[0] = len(frames[0]) if frames else 0
            return data

        sock2 = mock.create_autospec(ssl.SSLSocket, instance=True)
        sock2.pending.side_effect = lambda: pending_count[0]
        sock2.recv.side_effect = fake_recv
        client2.sock = sock2

        select_calls = [0]

        def fake_select(rlist, _w, _x, _timeout):
            select_calls[0] += 1
            if select_calls[0] == 1:
                return (rlist, [], [])
            raise AssertionError("select() should not block when second TLS record is pending")

        with (
            mock.patch.object(client2, "_send"),
            mock.patch.object(chat.select, "select", side_effect=fake_select),
        ):
            ok2 = chat.wait_until(
                [client2],
                lambda: client2.server_name is not None and client2.joined,
                time.monotonic() + 5.0,
            )
        self.assertTrue(ok2)
        self.assertEqual(select_calls[0], 1)


if __name__ == "__main__":
    unittest.main()
