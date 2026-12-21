#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline checks for the two-node JOIN probe's evidence."""
from pathlib import Path
import time
import unittest
from unittest.mock import patch

import armor_mesh_join as probe


class JoinProbeTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, probe.chat, "CHANNEL", probe.chat.CHANNEL)
        probe.chat.CHANNEL = "#local"
        self.clients = [
            probe.JoinClient(nick, probe.HOST, 0, use_tls=True, nick=nick, sasl_user="",
                             sasl_pass="", use_sasl=False, ca_file=Path("unused"), channel="#local")
            for nick in ("west", "east")
        ]
        for client in self.clients:
            client.server_name = client.nick + ".invalid"
            client._handle(f":{client.nick}!test@host JOIN :#local")
            self.assertTrue(client.joined)

    def test_only_exact_peer_and_channel_count(self):
        a, b = self.clients
        a._handle(":peer 353 west = #elsewhere :east")
        a._handle(":peer 353 west = #local :@eastern .northeast")
        a._handle(":east!test@host JOIN #elsewhere")
        b._handle("@time=123 :west!test@host JOIN #local")
        self.assertFalse(probe.client_visibility_complete(self.clients))
        a._handle(":peer 353 west = #local :!.@+EaSt!test@host")
        self.assertEqual(a.membership_source("east"), "353")
        self.assertEqual(b.membership_source("west"), "JOIN")
        self.assertTrue(probe.client_visibility_complete(self.clients))

    def test_names_repeats_only_for_missing_visibility(self):
        a, b = self.clients
        a._handle(":east!test@host JOIN #local")

        def after_second_query(clients, pred, deadline):
            if ask.call_count == 2:
                b._handle(":peer 353 east = #local :.west")
            return pred()

        with patch.object(b, "_send") as ask, patch.object(probe.chat, "wait_until", after_second_query):
            self.assertEqual(probe.request_visibility(self.clients, time.monotonic() + 1), (True, "ok"))
        self.assertEqual(ask.call_count, 2)
        ask.assert_called_with("NAMES #local")

    def test_immediate_send_detects_duplicate_and_still_checks_reverse(self):
        a, b = self.clients
        sends = []

        def deliver(sender, recipient, text, copies):
            sends.append(sender.nick)
            for _ in range(copies):
                recipient._handle(f":{sender.nick}!test@host PRIVMSG #local :{text}")

        with (
            patch.object(a, "send_privmsg", lambda text: deliver(a, b, text, 2)),
            patch.object(b, "send_privmsg", lambda text: deliver(b, a, text, 1)),
            patch.object(probe, "request_visibility", side_effect=AssertionError),
            patch.object(probe.chat, "wait_until", lambda clients, pred, deadline: pred()),
            patch.object(probe, "emit_receipt") as emit,
        ):
            self.assertEqual(probe.run_trial(1, "immediate", self.clients), 1)
        self.assertEqual(sends, ["west", "east"])
        self.assertEqual([c.args[-2:] for c in emit.call_args_list], [("duplicate", 2), ("ok", 1)])

    def test_read_error_keeps_prior_receipt_and_sent_status(self):
        a, b = self.clients
        with (
            patch.object(a, "send_privmsg",
                         lambda text: b._handle(f":west!test@host PRIVMSG #local :{text}")),
            patch.object(b, "send_privmsg") as reverse,
            patch.object(probe.chat, "wait_until", side_effect=[True, False, OSError("read failed")]),
            patch.object(probe, "emit_receipt") as emit,
        ):
            self.assertEqual(probe.run_trial(1, "immediate", self.clients), 1)
        reverse.assert_called_once()
        self.assertEqual([c.args[-3:] for c in emit.call_args_list],
                         [(True, "ok", 1), (True, "error", 0)])

    def test_timeout_does_not_skip_reverse_send(self):
        a, b = self.clients
        with (
            patch.object(a, "send_privmsg"),
            patch.object(b, "send_privmsg",
                         lambda text: a._handle(f":east!test@host PRIVMSG #local :{text}")),
            patch.object(probe.chat, "wait_until", lambda clients, pred, deadline: pred()),
            patch.object(probe, "emit_receipt") as emit,
        ):
            self.assertEqual(probe.run_trial(1, "immediate", self.clients), 1)
        self.assertEqual([c.args[-3:] for c in emit.call_args_list],
                         [(True, "timeout", 0), (True, "ok", 1)])

    def test_deadline_uses_observation_time(self):
        receiver = self.clients[0]
        with patch.object(probe.time, "monotonic", return_value=10.0):
            receiver._handle(":east!test@host PRIVMSG #local :payload")
        args = (receiver, "east", "#local", "payload")
        self.assertEqual(probe.matching_messages(*args, by=9.99), 0)
        self.assertEqual(probe.matching_messages(*args, by=10.0), 1)
        self.assertEqual(probe.matching_messages(*args), 1)

    def test_wrong_origin_and_channel_do_not_count(self):
        receiver = self.clients[0]
        receiver._handle(":east!test@host PRIVMSG #other :payload")
        receiver._handle(":wrong!test@host PRIVMSG #local :payload")
        self.assertEqual(probe.matching_messages(receiver, "east", "#local", "payload"), 0)
        self.assertTrue(probe.same_text_wrong_route(receiver, "east", "#local", "payload"))


if __name__ == "__main__":
    unittest.main()
