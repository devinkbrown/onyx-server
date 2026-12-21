#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mocked safety and evidence tests for the loopback netem timing tool."""

from __future__ import annotations

from collections import Counter
import json
import contextlib
import io
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import armor_daemon_netem as netem


def qdisc_data(*, loss: float | None = None, delay: float = 0.015,
               drops: int = 0, packets: int = 0, bytes: int = 0, qlen: int = 0,
               backlog: int = 0) -> list[dict[str, object]]:
    options: dict[str, object] = {
        "limit": 1000,
        "delay": {"delay": delay, "jitter": 0, "correlation": 0},
        "seed": 781,
        "ecn": False,
        "gap": 0,
    }
    if loss is not None:
        options["loss-random"] = {"loss": loss, "correlation": 0}
    return [{
        "kind": "netem",
        "handle": "1:",
        "root": True,
        "refcnt": 2,
        "options": options,
        "bytes": bytes,
        "packets": packets,
        "drops": drops,
        "overlimits": 0,
        "requeues": 0,
        "backlog": backlog,
        "qlen": qlen,
    }]


def snapshot(*, drops: int = 0, packets: int = 0, bytes: int = 0, retrans: int = 0,
             observed: int = 10, profile: str = "impaired") -> dict[str, object]:
    return {
        "snapshot_start_monotonic_ns": observed,
        "snapshot_end_monotonic_ns": observed + 2,
        "qdisc_sample_monotonic_ns": observed,
        "tcp_retrans_sample_monotonic_ns": observed + 1,
        "lo_mtu_bytes": 1500,
        "qdisc": netem.parse_root_qdisc(
            qdisc_data(loss=0.01 if profile == "impaired" else None,
                       drops=drops, packets=packets, bytes=bytes), profile,
        ),
        "tcp_retrans_segs": retrans,
    }


def client_timing_result(*, base: int = 90_000_000, connect_rtt: int = 30_000_000,
                         ping_rtt: int = 30_000_000) -> dict[str, int | bool]:
    connected = base + connect_rtt
    tls_verified = connected + 20_000_000
    irc_001 = tls_verified + 10_000_000
    ping_sent = irc_001
    first_pong = ping_sent + ping_rtt
    events = {
        "connect_start_monotonic_ns": base,
        "connected_monotonic_ns": connected,
        "handshake_start_monotonic_ns": connected,
        "tls_verified_monotonic_ns": tls_verified,
        "registration_start_monotonic_ns": tls_verified,
        "irc_001_monotonic_ns": irc_001,
        "ping_sent_monotonic_ns": ping_sent,
        "first_pong_monotonic_ns": first_pong,
    }
    events.update({
        "tcp_connect_ns": connect_rtt,
        "tls_handshake_ns": tls_verified - connected,
        "connect_to_verified_tls_ns": tls_verified - base,
        "registration_to_001_ns": irc_001 - tls_verified,
        "verified_tls_to_001_ns": irc_001 - tls_verified,
        "verified_tls_to_first_pong_ns": first_pong - tls_verified,
        "ping_round_trip_ns": ping_rtt,
        "connect_to_001_ns": irc_001 - base,
        "connect_to_first_pong_ns": first_pong - base,
        "exact_irc_001_and_pong_verified": True,
    })
    return events


class QdiscParsingTests(unittest.TestCase):
    def test_tc_command_reads_only_root_qdisc_for_lo_and_parses_counters(self) -> None:
        completed = mock.Mock(returncode=0, stdout=json.dumps(qdisc_data(loss=0.01, drops=3)),
                              stderr="")
        with mock.patch.object(netem.subprocess, "run", return_value=completed) as run:
            parsed = netem.read_tc_qdisc("impaired", "/sbin/tc")
        run.assert_called_once()
        args, kwargs = run.call_args
        self.assertEqual(("/sbin/tc", *netem.TC_COMMAND), args[0])
        self.assertEqual(10, kwargs["timeout"])
        self.assertEqual(3, parsed["counters"]["drops"])
        self.assertEqual(0.015, parsed["settings"]["delay_seconds"])
        self.assertEqual(0.01, parsed["settings"]["loss_random_fraction"])

    def test_clean_and_impaired_profiles_require_exact_delay_and_loss(self) -> None:
        clean = netem.parse_root_qdisc(qdisc_data(), "clean")
        impaired = netem.parse_root_qdisc(qdisc_data(loss=0.01), "impaired")
        self.assertEqual(0.0, clean["settings"]["loss_random_fraction"])
        self.assertEqual(0.01, impaired["settings"]["loss_random_fraction"])
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(qdisc_data(loss=0.01), "clean")
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(qdisc_data(loss=0.005), "impaired")
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(qdisc_data(loss=0.01, delay=0.016), "impaired")

    def test_rejects_non_root_extra_qdisc_and_unrequested_impairments(self) -> None:
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc([{**qdisc_data()[0], "root": False}], "clean")
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc([*qdisc_data(), {"kind": "fq_codel"}], "clean")
        data = qdisc_data()
        data[0]["options"]["duplicate"] = {"percentage": 1}
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(data, "clean")

    def test_rejects_negative_or_non_integer_qdisc_counters(self) -> None:
        data = qdisc_data()
        data[0]["drops"] = -1
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(data, "clean")
        data = qdisc_data()
        data[0]["drops"] = 1.5
        with self.assertRaises(RuntimeError):
            netem.parse_root_qdisc(data, "clean")

    def test_profile_drift_is_rejected_by_guest_snapshot_reader(self) -> None:
        expected = netem.parse_root_qdisc(qdisc_data(loss=0.01), "impaired")["identity"]
        drift = netem.parse_root_qdisc(qdisc_data(loss=0.01), "impaired")
        drift["identity"]["options"]["delay"]["delay"] = 0.02
        with mock.patch.object(netem, "require_loopback_only"), \
             mock.patch.object(netem, "read_lo_mtu", return_value=1500), \
             mock.patch.object(netem, "read_tc_qdisc", return_value=drift), \
             mock.patch.object(netem, "read_tcp_retrans_segs", return_value=0):
            with self.assertRaises(RuntimeError):
                netem.read_guest_snapshot("impaired", expected, 1500)

    def test_guest_snapshot_records_begin_end_and_counter_sample_times(self) -> None:
        qdisc = netem.parse_root_qdisc(qdisc_data(loss=0.01), "impaired")
        with mock.patch.object(netem, "require_loopback_only"), \
             mock.patch.object(netem, "read_lo_mtu", return_value=1500), \
             mock.patch.object(netem, "read_tc_qdisc", return_value=qdisc), \
             mock.patch.object(netem, "read_tcp_retrans_segs", return_value=3), \
             mock.patch.object(netem.time, "monotonic_ns", side_effect=(10, 20, 30, 40)):
            result = netem.read_guest_snapshot("impaired", qdisc["identity"], 1500)
        self.assertEqual(10, result["snapshot_start_monotonic_ns"])
        self.assertEqual(40, result["snapshot_end_monotonic_ns"])
        self.assertEqual(20, result["qdisc_sample_monotonic_ns"])
        self.assertEqual(30, result["tcp_retrans_sample_monotonic_ns"])

class GuestCounterTests(unittest.TestCase):
    def test_snmp_parser_reads_only_tcp_retrans_segs(self) -> None:
        contents = (
            "Ip: Forwarding DefaultTTL InReceives\n"
            "Ip: 1 64 0\n"
            "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
            "AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs "
            "OutRsts InCsumErrors\n"
            "Tcp: 1 200 120000 -1 2 3 4 5 6 7 8 9 10 11 12\n"
        )
        self.assertEqual(9, netem.parse_snmp_retrans_segs(contents))

    def test_snmp_parser_rejects_malformed_and_reset_values(self) -> None:
        with self.assertRaises(RuntimeError):
            netem.parse_snmp_retrans_segs("Tcp: RetransSegs\nTcp: -1\n")
        with self.assertRaises(RuntimeError):
            netem.parse_snmp_retrans_segs("Tcp: InSegs\nTcp: 4\n")
        earlier = snapshot(retrans=8)
        later = snapshot(retrans=7, observed=20)
        with self.assertRaises(RuntimeError):
            netem.assert_counters_monotonic(earlier, later)

    def test_qdisc_counter_reset_is_rejected(self) -> None:
        earlier = snapshot(drops=5, packets=8)
        later = snapshot(drops=4, packets=10, observed=20)
        with self.assertRaisesRegex(RuntimeError, "drops counter reset"):
            netem.assert_counters_monotonic(earlier, later)

    def test_loopback_only_guard_rejects_any_other_interface(self) -> None:
        netem.require_loopback_only([(1, "lo")])
        with self.assertRaisesRegex(RuntimeError, "only the loopback"):
            netem.require_loopback_only([(1, "lo"), (2, "eth0")])

    def test_queue_must_be_empty_before_connect(self) -> None:
        qdisc = netem.parse_root_qdisc(qdisc_data(qlen=1), "clean")
        with self.assertRaisesRegex(RuntimeError, "queue was not empty"):
            netem.assert_queue_empty({"qdisc": qdisc})


class TrialAndEvidenceTests(unittest.TestCase):
    def test_trial_schedule_is_fixed_balanced_and_alternates_ab_ba(self) -> None:
        schedule = netem.trial_schedule(10)
        self.assertEqual(20, len(schedule))
        self.assertEqual(Counter({chain: 10 for chain in netem.CHAIN_ORDER}),
                         Counter(chain for chain, _pair in schedule))
        self.assertEqual(
            [(netem.CHAIN_SHORT, 0), (netem.CHAIN_LONG_MLDSA65, 0),
             (netem.CHAIN_LONG_MLDSA65, 1), (netem.CHAIN_SHORT, 1)],
            schedule[:4],
        )
        with self.assertRaises(RuntimeError):
            netem.trial_schedule(9)

        plan = netem.build_trial_plan(10)
        self.assertEqual(22, len(plan))
        self.assertEqual([False, False], [item["measured"] for item in plan[:2]])
        self.assertEqual([True] * 20, [item["measured"] for item in plan[2:]])
        self.assertEqual([0, 1], [item["sequence_index"] for item in plan[:2]])
        self.assertEqual(21, plan[-1]["sequence_index"])

    def test_timing_evidence_reproduces_raw_events_and_enforces_round_trip_floor(self) -> None:
        result = client_timing_result()
        derived = netem.validate_timing_evidence(result, 80_000_000, 200_000_000)
        self.assertEqual(30_000_000, derived["tcp_connect_ns"])
        self.assertEqual(30_000_000, derived["ping_round_trip_ns"])

        mismatched = dict(result)
        mismatched["ping_round_trip_ns"] = 30_000_001
        with self.assertRaisesRegex(RuntimeError, "did not match"):
            netem.validate_timing_evidence(mismatched, 80_000_000, 200_000_000)

        out_of_order = dict(result)
        out_of_order["ping_sent_monotonic_ns"] = out_of_order["first_pong_monotonic_ns"] + 1
        with self.assertRaisesRegex(RuntimeError, "not ordered"):
            netem.validate_timing_evidence(out_of_order, 80_000_000, 200_000_000)

        with self.assertRaisesRegex(RuntimeError, "endpoint snapshot"):
            netem.validate_timing_evidence(result, 80_000_000, 179_999_999)
        with self.assertRaisesRegex(RuntimeError, "30 ms netem"):
            netem.validate_timing_evidence(
                client_timing_result(connect_rtt=netem.ROUND_TRIP_MIN_NS - 1),
                80_000_000, 200_000_000,
            )
        with self.assertRaisesRegex(RuntimeError, "30 ms netem"):
            netem.validate_timing_evidence(
                client_timing_result(ping_rtt=netem.ROUND_TRIP_MIN_NS - 1),
                80_000_000, 200_000_000,
            )

    def test_measured_intervals_require_positive_qdisc_packet_and_byte_deltas(self) -> None:
        positive = {
            "qdisc": {"packets": {"delta": 1}, "bytes": {"delta": 64}},
        }
        netem.validate_measured_traffic(positive)
        with self.assertRaisesRegex(RuntimeError, "no loopback qdisc packet"):
            netem.validate_measured_traffic({
                "qdisc": {"packets": {"delta": 0}, "bytes": {"delta": 64}},
            })
        with self.assertRaisesRegex(RuntimeError, "no loopback qdisc byte"):
            netem.validate_measured_traffic({
                "qdisc": {"packets": {"delta": 1}, "bytes": {"delta": 0}},
            })

    def test_summary_includes_measured_trials_and_excludes_warmup(self) -> None:
        measured = []
        for index in range(10):
            measured.append({
                "measured": True,
                "timings_ns": {field: index for field in netem.TIMING_FIELDS},
                "guest_interval": {
                    "counters": {"qdisc": {"drops": {"delta": 1}},
                                 "tcp_retrans_segs": {"delta": 1}},
                },
            })
        warmup = {
            "measured": False,
            "timings_ns": {field: 99999 for field in netem.TIMING_FIELDS},
            "guest_interval": {
                "counters": {"qdisc": {"drops": {"delta": 99}},
                             "tcp_retrans_segs": {"delta": 99}},
            },
        }
        summary = netem.summarize_measured_trials([warmup, *measured], 10)
        self.assertEqual(10, summary["measured_trials"])
        self.assertEqual(4.5, summary["metrics"]["tls_handshake_ns"]["median_ns"])
        self.assertAlmostEqual(8.55, summary["metrics"]["tls_handshake_ns"]["p95_ns"])
        self.assertAlmostEqual(8.91, summary["metrics"]["tls_handshake_ns"]["p99_ns"])
        self.assertEqual(10, summary["guest_interval_qdisc_drops"])
        self.assertEqual(10, summary["guest_interval_tcp_retrans_segs"])

    def test_aggregate_evidence_requires_positive_impaired_and_zero_clean_drops(self) -> None:
        positive = {
            chain: {"guest_interval_qdisc_drops": 1,
                    "guest_interval_tcp_retrans_segs": 1}
            for chain in netem.CHAIN_ORDER
        }
        netem.validate_aggregate_evidence("impaired", positive)
        netem.validate_aggregate_evidence(
            "clean", {chain: {"guest_interval_qdisc_drops": 0,
                              "guest_interval_tcp_retrans_segs": 0}
                      for chain in netem.CHAIN_ORDER},
        )
        with self.assertRaises(RuntimeError):
            netem.validate_aggregate_evidence(
                "impaired", {chain: {"guest_interval_qdisc_drops": 1,
                                     "guest_interval_tcp_retrans_segs": 0}
                             for chain in netem.CHAIN_ORDER},
            )
        with self.assertRaises(RuntimeError):
            netem.validate_aggregate_evidence(
                "clean", {chain: {"guest_interval_qdisc_drops": 1,
                                  "guest_interval_tcp_retrans_segs": 0}
                          for chain in netem.CHAIN_ORDER},
            )
        with self.assertRaises(netem.InconclusiveEvidence):
            netem.validate_aggregate_evidence(
                "impaired", {chain: {"guest_interval_qdisc_drops": 0,
                                     "guest_interval_tcp_retrans_segs": 0}
                             for chain in netem.CHAIN_ORDER},
            )

    def test_failure_report_preserves_stage_index_and_sanitizes_secret_text(self) -> None:
        report: dict[str, object] = {"status": "running"}
        stage = {"stage": "measured", "stage_index": 7, "sequence_index": 7}
        netem.mark_failure(report, stage, RuntimeError("-----BEGIN PRIVATE KEY----- hidden"), "failed")
        self.assertEqual("failed", report["status"])
        self.assertEqual(7, report["failure_stage_index"])
        self.assertEqual("details suppressed", report["failure"]["message"])
        self.assertIn('"failure_stage_index": 7', json.dumps(report))

    def test_trial_cleanup_order_keeps_tls_open_through_endpoint_snapshot(self) -> None:
        events: list[str] = []
        first = snapshot(packets=2, bytes=100, observed=10_000_000)
        second = snapshot(packets=2, bytes=100, observed=80_000_000)
        endpoint = snapshot(drops=2, packets=8, bytes=600, retrans=1, observed=200_000_000)

        class FakeDaemon:
            def close(self) -> None:
                events.append("daemon.close")

        class FakeWorker:
            tls_open = True

            def _connect_and_tls(self) -> dict[str, int]:
                events.append("connect")
                return client_timing_result()

            def _register_and_ping(self, result: dict[str, int]) -> None:
                self.assert_tls_open()
                events.append("register_and_ping")

            def assert_tls_open(self) -> None:
                if not self.tls_open:
                    raise AssertionError("TLS socket was closed before PONG snapshot")

        worker = FakeWorker()
        snapshots = iter((first, second, endpoint))

        def read_snapshot(*_args: object, **_kwargs: object) -> dict[str, object]:
            next_snapshot = next(snapshots)
            if next_snapshot is endpoint:
                worker.assert_tls_open()
            events.append("snapshot")
            return next_snapshot

        def cleanup(_workers: list[FakeWorker], _control: object) -> None:
            events.append("cleanup")
            worker.tls_open = False

        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(netem.measure, "launch_daemon",
                               side_effect=lambda *_args: (events.append("launch") or FakeDaemon())), \
             mock.patch.object(netem.measure, "make_workers",
                               side_effect=lambda *_args: (events.append("make_workers") or [worker])), \
             mock.patch.object(netem.measure, "cleanup_workers", side_effect=cleanup), \
             mock.patch.object(netem, "read_guest_snapshot", side_effect=read_snapshot), \
             mock.patch.object(netem.time, "sleep"):
            trial, final_snapshot = netem.run_trial(
                Path("/daemon"), Path(temporary), "impaired", netem.CHAIN_SHORT,
                (Path("cert"), Path("key")), Path("ca"), b"leaf", (b"leaf",),
                (b"leaf", b"root"), {"chain": netem.CHAIN_SHORT},
                first["qdisc"]["identity"], 1500, None, measured=True,
                sequence_index=1, chain_trial_index=1,
            )

        self.assertEqual(
            ["launch", "make_workers", "snapshot", "snapshot", "connect",
             "register_and_ping", "snapshot", "cleanup", "daemon.close"],
            events,
        )
        self.assertIs(endpoint, final_snapshot)
        self.assertTrue(trial["measured"])
        self.assertEqual(2, trial["guest_interval"]["counters"]["qdisc"]["drops"]["delta"])
        self.assertEqual(1, trial["guest_interval"]["counters"]["tcp_retrans_segs"]["delta"])
        self.assertEqual(500, trial["guest_interval"]["counters"]["qdisc"]["bytes"]["delta"])

    def test_daemon_close_runs_even_if_worker_cleanup_raises(self) -> None:
        events: list[str] = []

        class FakeDaemon:
            def close(self) -> None:
                events.append("daemon.close")

        class FakeWorker:
            def _connect_and_tls(self) -> dict[str, int | bool]:
                events.append("connect")
                return client_timing_result()

            def _register_and_ping(self, _result: dict[str, int]) -> None:
                events.append("register_and_ping")

        worker = FakeWorker()
        stable_first = snapshot(packets=2, bytes=100, observed=10_000_000)
        stable = snapshot(packets=2, bytes=100, observed=80_000_000)
        endpoint = snapshot(drops=1, packets=3, bytes=200, retrans=1,
                            observed=200_000_000)
        snapshots = iter((stable_first, stable, endpoint))

        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(netem.measure, "launch_daemon", return_value=FakeDaemon()), \
             mock.patch.object(netem.measure, "make_workers", return_value=[worker]), \
             mock.patch.object(netem.measure, "cleanup_workers",
                               side_effect=lambda *_args: (events.append("cleanup") or
                                                           (_ for _ in ()).throw(RuntimeError("cleanup")))), \
             mock.patch.object(netem, "read_guest_snapshot", side_effect=lambda *_args, **_kwargs: next(snapshots)), \
             mock.patch.object(netem.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "cleanup"):
                netem.run_trial(
                    Path("/daemon"), Path(temporary), "impaired", netem.CHAIN_SHORT,
                    (Path("cert"), Path("key")), Path("ca"), b"leaf", (b"leaf",),
                    (b"leaf", b"root"), {"chain": netem.CHAIN_SHORT},
                    stable["qdisc"]["identity"], 1500, None, measured=True,
                    sequence_index=1, chain_trial_index=1,
                )
        self.assertEqual(["connect", "register_and_ping", "cleanup", "daemon.close"], events)

    def test_interrupt_during_trial_cleans_workers_then_daemon(self) -> None:
        events: list[str] = []

        class FakeDaemon:
            def close(self) -> None:
                events.append("daemon.close")

        class FakeWorker:
            def _connect_and_tls(self) -> dict[str, int | bool]:
                events.append("connect")
                raise KeyboardInterrupt

        worker = FakeWorker()
        stable_first = snapshot(packets=2, bytes=100, observed=10_000_000)
        stable = snapshot(packets=2, bytes=100, observed=80_000_000)
        snapshots = iter((stable_first, stable))

        def cleanup(_workers: list[FakeWorker], _control: object) -> None:
            events.append("cleanup")

        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(netem.measure, "launch_daemon", return_value=FakeDaemon()), \
             mock.patch.object(netem.measure, "make_workers", return_value=[worker]), \
             mock.patch.object(netem.measure, "cleanup_workers", side_effect=cleanup), \
             mock.patch.object(netem, "read_guest_snapshot",
                               side_effect=lambda *_args, **_kwargs: next(snapshots)), \
             mock.patch.object(netem.time, "sleep"):
            with self.assertRaises(KeyboardInterrupt):
                netem.run_trial(
                    Path("/daemon"), Path(temporary), "impaired", netem.CHAIN_SHORT,
                    (Path("cert"), Path("key")), Path("ca"), b"leaf", (b"leaf",),
                    (b"leaf", b"root"), {"chain": netem.CHAIN_SHORT},
                    stable["qdisc"]["identity"], 1500, None, measured=True,
                    sequence_index=1, chain_trial_index=1,
                )
        self.assertEqual(["connect", "cleanup", "daemon.close"], events)


class CliTests(unittest.TestCase):
    def test_sigterm_handler_raises_interrupt_for_trial_finalizers(self) -> None:
        with self.assertRaises(KeyboardInterrupt):
            netem._interrupt_handler(signal.SIGTERM, None)

    def test_cli_requires_profile_inputs_defaults_to_100_and_accepts_smoke_10(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            netem.parse_args([])
        required = ["--binary", "/bin/true", "--openssl", "/bin/true",
                    "--scratch-dir", "/tmp", "--profile", "clean"]
        self.assertEqual(100, netem.parse_args(required).trials)
        self.assertEqual(10, netem.parse_args([*required, "--trials", "10"]).trials)
        with self.assertRaises(RuntimeError):
            netem.parse_args([*required, "--trials", "9"])

    def test_main_emits_full_inconclusive_json_when_impaired_profile_has_no_loss(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(
                binary=Path(sys.executable),
                openssl="openssl",
                scratch_dir=Path(temporary),
                profile="impaired",
                trials=10,
            )
            qdisc = netem.parse_root_qdisc(qdisc_data(loss=0.01), "impaired")
            profile = {"lo_mtu_bytes": 1500, "qdisc": qdisc}
            profile_snapshot = snapshot(profile="impaired")

            def prepare_identity(_openssl: str, _root: Path, chain: str) -> tuple[object, ...]:
                return (
                    (Path(f"{chain}.crt"), Path(f"{chain}.key")),
                    Path("ca.crt"),
                    (b"leaf-der",),
                    (b"leaf-der", b"root-der"),
                    {"chain": chain},
                )

            def fake_trial(*call_args: object, **call_kwargs: object) -> tuple[dict[str, object], dict[str, object]]:
                chain = call_args[3]
                return ({
                    "sequence_index": call_kwargs["sequence_index"],
                    "chain_trial_index": call_kwargs["chain_trial_index"],
                    "chain": chain,
                    "measured": call_kwargs["measured"],
                    "timings_ns": {field: 100 for field in netem.TIMING_FIELDS},
                    "guest_interval": {
                        "counters": {
                            "qdisc": {"drops": {"delta": 0}},
                            "tcp_retrans_segs": {"delta": 0},
                        },
                    },
                }, profile_snapshot)

            output = io.StringIO()
            with contextlib.redirect_stdout(output), \
                 mock.patch.object(netem, "parse_args", return_value=args), \
                 mock.patch.object(netem, "require_platform"), mock.patch.dict(netem.os.environ), \
                 mock.patch.object(netem.measure, "resolve_openssl", return_value="/usr/bin/openssl"), \
                 mock.patch.object(netem, "locate_tc", return_value="/usr/sbin/tc"), \
                 mock.patch.object(netem, "tc_version_text", return_value="tc utility, iproute2-7.0.0"), \
                 mock.patch.object(netem.measure, "sha256", return_value="d" * 64), \
                 mock.patch.object(netem.measure, "version_text", return_value="onyx-server test"), \
                 mock.patch.object(netem.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout="OpenSSL test\n", stderr="")), \
                 mock.patch.object(netem, "inspect_profile", return_value=profile), \
                 mock.patch.object(netem, "read_guest_snapshot", return_value=profile_snapshot), \
                 mock.patch.object(netem, "assert_queue_empty"), \
                 mock.patch.object(netem.measure, "prepare_identity", side_effect=prepare_identity), \
                 mock.patch.object(netem, "run_trial", side_effect=fake_trial):
                status = netem.main()

        self.assertEqual(2, status, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual("inconclusive", report["status"])
        self.assertEqual(22, report["trial_plan"]["planned_trial_count"])
        self.assertEqual(2, len(report["warmups"]))
        self.assertEqual(20, len(report["trials"]))
        self.assertEqual(21, report["failure_stage_index"])
        self.assertEqual("aggregate_evidence", report["failure"]["stage"])
        self.assertEqual(netem.CHAIN_SHORT, report["failure"]["chain"])


if __name__ == "__main__":
    unittest.main()
