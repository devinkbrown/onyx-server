#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure verified TLS and IRC completion under fixed loopback netem profiles.

The tool is intended for an isolated Linux guest exposing only ``lo``. It
samples the root loopback qdisc and the guest-wide TCP ``RetransSegs`` counter
over each complete TLS plus IRC registration/PING interval. Those counters are
guest-wide evidence and are not attributed to individual packets or phases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence


def find_repository_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "armor_daemon_measure.py").is_file():
            return parent
    raise RuntimeError("could not locate tools/armor_daemon_measure.py")


REPO_ROOT = find_repository_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import armor_daemon_measure as measure  # noqa: E402


PROFILE_CHOICES = ("clean", "impaired")
CHAIN_CHOICES = measure.CHAIN_CHOICES
CHAIN_SHORT = measure.CHAIN_SHORT
CHAIN_LONG_MLDSA65 = measure.CHAIN_LONG_MLDSA65
CHAIN_ORDER = (measure.CHAIN_SHORT, measure.CHAIN_LONG_MLDSA65)
HYBRID_GROUP = next(group for group in measure.GROUPS if group["id"] == 0x11EC)
EXPECTED_DELAY_S = 0.015
EXPECTED_LOSS = {"clean": 0.0, "impaired": 0.01}
QUIET_SECONDS = 0.05
ROUND_TRIP_NOMINAL_NS = 30_000_000
ROUND_TRIP_TOLERANCE_NS = 5_000_000
ROUND_TRIP_MIN_NS = ROUND_TRIP_NOMINAL_NS - ROUND_TRIP_TOLERANCE_NS
COUNTER_FIELDS = ("bytes", "packets", "drops", "overlimits", "requeues")
QUEUE_FIELDS = ("qlen", "backlog")
TIMING_FIELDS = (
    "tcp_connect_ns",
    "tls_handshake_ns",
    "connect_to_verified_tls_ns",
    "registration_to_001_ns",
    "verified_tls_to_001_ns",
    "verified_tls_to_first_pong_ns",
    "ping_round_trip_ns",
    "connect_to_001_ns",
    "connect_to_first_pong_ns",
)
TC_COMMAND = ("-j", "-s", "qdisc", "show", "dev", "lo")
EVENT_FIELDS = (
    "connect_start_monotonic_ns",
    "connected_monotonic_ns",
    "handshake_start_monotonic_ns",
    "tls_verified_monotonic_ns",
    "registration_start_monotonic_ns",
    "irc_001_monotonic_ns",
    "ping_sent_monotonic_ns",
    "first_pong_monotonic_ns",
)


class InconclusiveEvidence(RuntimeError):
    def __init__(self, chain: str, evidence: str, value: int):
        super().__init__(f"impaired profile did not observe positive {evidence} for {chain}")
        self.chain = chain
        self.evidence = evidence
        self.value = value


def require(condition: bool, message: str) -> None:
    measure.require(condition, message)


def nonnegative_int(value: Any, label: str) -> int:
    require(isinstance(value, int) and not isinstance(value, bool) and value >= 0,
            f"{label} must be a nonnegative integer")
    return value


def parse_integer_text(value: str, label: str) -> int:
    require(re.fullmatch(r"[0-9]+", value) is not None,
            f"{label} must be a nonnegative integer")
    return int(value, 10)


def require_loopback_only(if_nameindex: Sequence[tuple[int, str]] | None = None) -> None:
    interfaces = socket.if_nameindex() if if_nameindex is None else if_nameindex
    names = [name for _index, name in interfaces]
    require(names == ["lo"], "guest must expose only the loopback interface lo")


def read_lo_mtu(path: Path = Path("/sys/class/net/lo/mtu")) -> int:
    value = parse_integer_text(path.read_text(encoding="ascii").strip(), "lo MTU")
    require(value > 0, "lo MTU must be positive")
    return value


def parse_snmp_retrans_segs(contents: str) -> int:
    tcp_lines = [line.split() for line in contents.splitlines() if line.startswith("Tcp:")]
    require(len(tcp_lines) == 2 and all(line[0] == "Tcp:" for line in tcp_lines),
            "/proc/net/snmp must contain one Tcp header and one Tcp values line")
    header = tcp_lines[0][1:]
    values = tcp_lines[1][1:]
    require(len(header) == len(values) and len(set(header)) == len(header),
            "/proc/net/snmp Tcp header and values do not match")
    require("RetransSegs" in header, "/proc/net/snmp Tcp line omitted RetransSegs")
    index = header.index("RetransSegs")
    return parse_integer_text(values[index], "Tcp RetransSegs")


def read_tcp_retrans_segs(path: Path = Path("/proc/net/snmp")) -> int:
    return parse_snmp_retrans_segs(path.read_text(encoding="ascii"))


def _number(value: Any, label: str) -> float:
    require(isinstance(value, (int, float)) and not isinstance(value, bool),
            f"{label} must be numeric")
    result = float(value)
    require(result >= 0, f"{label} must be nonnegative")
    return result


def parse_duration_seconds(value: Any, label: str) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _number(value, label)
    require(isinstance(value, str), f"{label} must be numeric or a duration string")
    match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(ns|us|µs|ms|s)\s*", value)
    require(match is not None, f"{label} has an unsupported duration format")
    amount = float(match.group(1))
    scale = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0}[match.group(2)]
    return amount * scale


def _parse_delay(options: dict[str, Any]) -> tuple[float, float, float]:
    raw_delay = options.get("delay", 0)
    if isinstance(raw_delay, dict):
        require(set(raw_delay) <= {"delay", "jitter", "correlation"},
                "netem delay has unexpected modifiers")
        delay = parse_duration_seconds(raw_delay.get("delay", 0), "netem delay")
        jitter = parse_duration_seconds(raw_delay.get("jitter", 0), "netem jitter")
        correlation = _number(raw_delay.get("correlation", 0), "netem delay correlation")
        return delay, jitter, correlation
    return parse_duration_seconds(raw_delay, "netem delay"), 0.0, 0.0


def _parse_percent_fraction(value: Any, label: str) -> float:
    if isinstance(value, str) and value.rstrip().endswith("%"):
        number = _number(float(value.rstrip()[:-1]), label)
        require(number <= 100, f"{label} is above 100 percent")
        return number / 100.0
    return _number(value, label)


def _parse_loss(options: dict[str, Any]) -> tuple[float, float]:
    if "loss-random" in options:
        raw_loss = options["loss-random"]
        require(isinstance(raw_loss, dict), "netem loss-random must be an object")
        require(set(raw_loss) <= {"loss", "correlation"},
                "netem random loss has unexpected modifiers")
        loss = _parse_percent_fraction(raw_loss.get("loss", 0), "netem random loss")
        correlation = _number(raw_loss.get("correlation", 0), "netem loss correlation")
    elif "loss" in options:
        raw_loss = options["loss"]
        require(isinstance(raw_loss, dict) and set(raw_loss) == {"random"},
                "netem loss must use the random loss mode")
        random_loss = raw_loss["random"]
        require(isinstance(random_loss, dict)
                and set(random_loss) <= {"percentage", "correlation"},
                "netem random loss has unexpected modifiers")
        percentage = _number(random_loss.get("percentage", 0), "netem random loss percentage")
        require(percentage <= 100, "netem random loss is above 100 percent")
        loss = percentage / 100.0
        correlation = _number(random_loss.get("correlation", 0), "netem loss correlation")
    else:
        loss, correlation = 0.0, 0.0
    require(loss <= 1.0, "netem random loss is above 100 percent")
    return loss, correlation


def parse_root_qdisc(data: Any, profile: str) -> dict[str, Any]:
    require(profile in PROFILE_CHOICES, "unsupported netem profile")
    require(isinstance(data, list) and len(data) == 1,
            "tc must report exactly one loopback qdisc")
    qdisc = data[0]
    require(isinstance(qdisc, dict) and qdisc.get("root") is True,
            "loopback qdisc must be a root qdisc")
    require(qdisc.get("kind") == "netem", "loopback root qdisc kind must be netem")
    options = qdisc.get("options")
    require(isinstance(options, dict), "loopback netem qdisc omitted options")
    allowed_options = {"limit", "delay", "loss-random", "loss", "seed", "ecn", "gap"}
    require(set(options) <= allowed_options, "netem qdisc contains an unrequested impairment")

    delay, jitter, delay_correlation = _parse_delay(options)
    loss, loss_correlation = _parse_loss(options)
    expected_loss = EXPECTED_LOSS[profile]
    require(abs(delay - EXPECTED_DELAY_S) <= 1e-12,
            "loopback netem delay differs from the expected 15 ms")
    require(abs(loss - expected_loss) <= 1e-12,
            f"loopback netem loss differs from the expected {profile} profile")
    require(jitter == 0 and delay_correlation == 0 and loss_correlation == 0,
            "loopback netem jitter or correlation must be zero")
    require(options.get("ecn", False) is False, "loopback netem ECN must be disabled")
    require(_number(options.get("gap", 0), "netem gap") == 0,
            "loopback netem gap must be zero")
    if "limit" in options:
        require(_number(options["limit"], "netem queue limit") > 0,
                "loopback netem queue limit must be positive")
    if "seed" in options:
        nonnegative_int(options["seed"], "netem seed")

    counters: dict[str, int] = {}
    nested_stats = qdisc.get("stats", {})
    require(isinstance(nested_stats, dict), "tc qdisc stats must be an object")
    for field in (*COUNTER_FIELDS, *QUEUE_FIELDS):
        value = qdisc.get(field, nested_stats.get(field))
        require(value is not None, f"tc qdisc omitted {field}")
        counters[field] = nonnegative_int(value, f"tc qdisc {field}")

    identity = {
        "kind": qdisc["kind"],
        "handle": qdisc.get("handle"),
        "root": True,
        "options": options,
    }
    return {
        "identity": identity,
        "settings": {
            "kind": "netem",
            "handle": qdisc.get("handle"),
            "delay_seconds": delay,
            "jitter_seconds": jitter,
            "delay_correlation": delay_correlation,
            "loss_random_fraction": loss,
            "loss_correlation": loss_correlation,
            "ecn": options.get("ecn", False),
            "gap": options.get("gap", 0),
            "limit": options.get("limit"),
            "seed": options.get("seed"),
            "raw_options": options,
        },
        "counters": counters,
    }


def parse_tc_qdisc_json(contents: str, profile: str) -> dict[str, Any]:
    try:
        data = json.loads(contents)
    except json.JSONDecodeError as exc:
        raise RuntimeError("tc returned invalid JSON") from exc
    return parse_root_qdisc(data, profile)


def locate_tc() -> str:
    path = shutil.which("tc")
    require(path is not None, "could not locate tc")
    return str(Path(path).resolve(strict=True))


def read_tc_qdisc(profile: str, tc: str | None = None) -> dict[str, Any]:
    executable = locate_tc() if tc is None else tc
    result = subprocess.run(
        (executable, *TC_COMMAND),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
        text=True,
    )
    require(result.returncode == 0 and not result.stderr,
            "could not read tc qdisc state for lo")
    return parse_tc_qdisc_json(result.stdout, profile)


def tc_version_text(tc: str) -> str:
    result = subprocess.run((tc, "-V"), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=10, text=True)
    require(result.returncode == 0, "could not identify the local tc/iproute2 version")
    return (result.stdout + result.stderr).strip()


def snapshot_counters(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "qdisc": {key: snapshot["qdisc"]["counters"][key] for key in COUNTER_FIELDS},
        "tcp_retrans_segs": snapshot["tcp_retrans_segs"],
    }


def assert_counters_monotonic(earlier: dict[str, Any], later: dict[str, Any]) -> None:
    first = snapshot_counters(earlier)
    second = snapshot_counters(later)
    for key in COUNTER_FIELDS:
        require(second["qdisc"][key] >= first["qdisc"][key],
                f"tc qdisc {key} counter reset")
    require(second["tcp_retrans_segs"] >= first["tcp_retrans_segs"],
            "Tcp RetransSegs counter reset")


def assert_queue_empty(snapshot: dict[str, Any]) -> None:
    queue = snapshot["qdisc"]["counters"]
    require(queue["qlen"] == 0 and queue["backlog"] == 0,
            "loopback netem queue was not empty before connect")


def read_guest_snapshot(profile: str, expected_identity: dict[str, Any] | None = None,
                        expected_mtu: int | None = None, *,
                        tc: str | None = None) -> dict[str, Any]:
    snapshot_start_ns = time.monotonic_ns()
    require_loopback_only()
    mtu = read_lo_mtu()
    qdisc = read_tc_qdisc(profile, tc)
    qdisc_sample_ns = time.monotonic_ns()
    if expected_identity is not None:
        require(qdisc["identity"] == expected_identity,
                "loopback netem profile changed during measurement")
    if expected_mtu is not None:
        require(mtu == expected_mtu, "lo MTU changed during measurement")
    retrans_segs = read_tcp_retrans_segs()
    tcp_sample_ns = time.monotonic_ns()
    snapshot_end_ns = time.monotonic_ns()
    require(snapshot_start_ns <= qdisc_sample_ns <= tcp_sample_ns <= snapshot_end_ns,
            "guest snapshot monotonic timestamps were not ordered")
    return {
        "snapshot_start_monotonic_ns": snapshot_start_ns,
        "snapshot_end_monotonic_ns": snapshot_end_ns,
        "qdisc_sample_monotonic_ns": qdisc_sample_ns,
        "tcp_retrans_sample_monotonic_ns": tcp_sample_ns,
        "lo_mtu_bytes": mtu,
        "qdisc": qdisc,
        "tcp_retrans_segs": retrans_segs,
    }


def inspect_profile(profile: str, *, tc: str | None = None) -> dict[str, Any]:
    require_loopback_only()
    mtu = read_lo_mtu()
    qdisc = read_tc_qdisc(profile, tc)
    return {"lo_mtu_bytes": mtu, "qdisc": qdisc}


def trial_schedule(trials: int) -> list[tuple[str, int]]:
    require(trials >= 10, "--trials must be at least 10")
    schedule: list[tuple[str, int]] = []
    for pair_index in range(trials):
        order = CHAIN_ORDER if pair_index % 2 == 0 else tuple(reversed(CHAIN_ORDER))
        schedule.extend((chain, pair_index) for chain in order)
    return schedule


def build_trial_plan(trials: int) -> list[dict[str, Any]]:
    plan: list[dict[str, Any]] = []
    sequence_index = 0
    chain_trial_indexes = {chain: 0 for chain in CHAIN_ORDER}
    for chain in CHAIN_ORDER:
        plan.append({
            "sequence_index": sequence_index,
            "phase": "warmup",
            "chain": chain,
            "chain_trial_index": 0,
            "measured": False,
        })
        sequence_index += 1
    for chain, _pair_index in trial_schedule(trials):
        chain_trial_indexes[chain] += 1
        plan.append({
            "sequence_index": sequence_index,
            "phase": "measured",
            "chain": chain,
            "chain_trial_index": chain_trial_indexes[chain],
            "measured": True,
        })
        sequence_index += 1
    return plan


def validate_timing_evidence(client_result: dict[str, Any], interval_start_ns: int,
                             interval_end_ns: int) -> dict[str, int]:
    interval_start_ns = nonnegative_int(interval_start_ns, "trial interval start")
    interval_end_ns = nonnegative_int(interval_end_ns, "trial interval end")
    require(interval_start_ns <= interval_end_ns,
            "trial interval timestamps moved backwards")
    events = {field: nonnegative_int(client_result.get(field), field) for field in EVENT_FIELDS}
    ordered = [events[field] for field in EVENT_FIELDS]
    require(all(first <= second for first, second in zip(ordered, ordered[1:])),
            "raw client event timestamps were not ordered")
    require(interval_start_ns <= events["connect_start_monotonic_ns"],
            "connect start preceded the completed quiet baseline")
    require(events["first_pong_monotonic_ns"] <= interval_end_ns,
            "matching PONG followed the endpoint snapshot start")

    derived = {
        "tcp_connect_ns": events["connected_monotonic_ns"] - events["connect_start_monotonic_ns"],
        "tls_handshake_ns": events["tls_verified_monotonic_ns"] - events["handshake_start_monotonic_ns"],
        "connect_to_verified_tls_ns": events["tls_verified_monotonic_ns"] - events["connect_start_monotonic_ns"],
        "registration_to_001_ns": events["irc_001_monotonic_ns"] - events["registration_start_monotonic_ns"],
        "verified_tls_to_001_ns": events["irc_001_monotonic_ns"] - events["tls_verified_monotonic_ns"],
        "verified_tls_to_first_pong_ns": events["first_pong_monotonic_ns"] - events["tls_verified_monotonic_ns"],
        "ping_round_trip_ns": events["first_pong_monotonic_ns"] - events["ping_sent_monotonic_ns"],
        "connect_to_001_ns": events["irc_001_monotonic_ns"] - events["connect_start_monotonic_ns"],
        "connect_to_first_pong_ns": events["first_pong_monotonic_ns"] - events["connect_start_monotonic_ns"],
    }
    for field, expected in derived.items():
        actual = nonnegative_int(client_result.get(field), field)
        require(actual == expected, f"derived {field} did not match its raw event timestamps")

    require(client_result.get("exact_irc_001_and_pong_verified") is True,
            "IRC 001 and matching PONG were not marked verified")
    for field in ("tcp_connect_ns", "ping_round_trip_ns"):
        require(derived[field] >= ROUND_TRIP_MIN_NS,
                f"{field} was below the 30 ms netem round-trip floor with tolerance")
    return derived


def validate_measured_traffic(interval: dict[str, Any]) -> None:
    packet_delta = interval["qdisc"]["packets"]["delta"]
    byte_delta = interval["qdisc"]["bytes"]["delta"]
    require(packet_delta > 0, "measured guest interval had no loopback qdisc packet movement")
    require(byte_delta > 0, "measured guest interval had no loopback qdisc byte movement")


def counter_delta(start: dict[str, Any], end: dict[str, Any]) -> dict[str, Any]:
    assert_counters_monotonic(start, end)
    start_values = snapshot_counters(start)
    end_values = snapshot_counters(end)
    return {
        "qdisc": {
            key: {"start": start_values["qdisc"][key], "end": end_values["qdisc"][key],
                  "delta": end_values["qdisc"][key] - start_values["qdisc"][key]}
            for key in COUNTER_FIELDS
        },
        "tcp_retrans_segs": {
            "start": start_values["tcp_retrans_segs"],
            "end": end_values["tcp_retrans_segs"],
            "delta": end_values["tcp_retrans_segs"] - start_values["tcp_retrans_segs"],
        },
    }


def run_trial(binary: Path, root: Path, profile: str, chain_label: str,
              identity: tuple[Path, Path], ca_file: Path, expected_leaf_der: bytes,
              expected_presented_chain: tuple[bytes, ...],
              expected_verified_chain: tuple[bytes, ...], chain_manifest: dict[str, Any],
              expected_identity: dict[str, Any], expected_mtu: int,
              previous_snapshot: dict[str, Any] | None, *, measured: bool,
              sequence_index: int, chain_trial_index: int) -> tuple[dict[str, Any], dict[str, Any]]:
    work = root / f"trial-{sequence_index:04d}-{chain_label}-{time.monotonic_ns()}"
    work.mkdir(mode=0o700)
    daemon: Any | None = None
    workers: list[Any] = []
    control = measure.BatchControl()
    trial: dict[str, Any] | None = None
    try:
        daemon = measure.launch_daemon(binary, work, HYBRID_GROUP, identity)
        workers = measure.make_workers(
            1,
            HYBRID_GROUP,
            daemon,
            ca_file,
            expected_leaf_der,
            expected_presented_chain,
            expected_verified_chain,
            chain_label,
            "timing",
            control,
            [],
        )
        require(len(workers) == 1, "make_workers did not create exactly one timing worker")

        quiet_first = read_guest_snapshot(profile, expected_identity, expected_mtu)
        if previous_snapshot is not None:
            assert_counters_monotonic(previous_snapshot, quiet_first)
        assert_queue_empty(quiet_first)
        time.sleep(QUIET_SECONDS)
        quiet_second = read_guest_snapshot(profile, expected_identity, expected_mtu)
        require(quiet_first["snapshot_end_monotonic_ns"]
                <= quiet_second["snapshot_start_monotonic_ns"],
                "quiet baseline snapshots overlapped or moved backwards")
        assert_counters_monotonic(quiet_first, quiet_second)
        assert_queue_empty(quiet_second)
        require(snapshot_counters(quiet_first) == snapshot_counters(quiet_second),
                "loopback and TCP counters changed during the quiet baseline")

        worker = workers[0]
        client_result = worker._connect_and_tls()
        worker._register_and_ping(client_result)
        client_result["exact_irc_001_and_pong_verified"] = True
        endpoint = read_guest_snapshot(profile, expected_identity, expected_mtu)
        interval = counter_delta(quiet_second, endpoint)
        interval_start_ns = quiet_second["snapshot_end_monotonic_ns"]
        interval_end_ns = endpoint["snapshot_start_monotonic_ns"]
        duration_ns = interval_end_ns - interval_start_ns
        require(duration_ns >= 0, "guest counter interval monotonic clock moved backwards")
        derived_timings = validate_timing_evidence(client_result, interval_start_ns, interval_end_ns)
        if measured:
            validate_measured_traffic(interval)
        trial = {
            "sequence_index": sequence_index,
            "chain_trial_index": chain_trial_index,
            "chain": chain_label,
            "profile": profile,
            "measured": measured,
            "configured_group_id": HYBRID_GROUP["id"],
            "chain_manifest_sha256": hashlib.sha256(
                json.dumps(chain_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "quiet_baseline": {"first": quiet_first, "stable": quiet_second},
            "guest_interval": {
                "start_monotonic_ns": interval_start_ns,
                "end_monotonic_ns": interval_end_ns,
                "duration_ns": duration_ns,
                "baseline_snapshot_end_monotonic_ns": quiet_second["snapshot_end_monotonic_ns"],
                "endpoint_snapshot_start_monotonic_ns": endpoint["snapshot_start_monotonic_ns"],
                "counter_sample_windows": {
                    "qdisc": {
                        "start_monotonic_ns": quiet_second["qdisc_sample_monotonic_ns"],
                        "end_monotonic_ns": endpoint["qdisc_sample_monotonic_ns"],
                    },
                    "tcp_retrans_segs": {
                        "start_monotonic_ns": quiet_second["tcp_retrans_sample_monotonic_ns"],
                        "end_monotonic_ns": endpoint["tcp_retrans_sample_monotonic_ns"],
                    },
                },
                "counter_scope": "guest-wide interval; no packet or phase attribution",
                "counters": interval,
            },
            "timing_sanity": {
                "nominal_round_trip_minimum_ns": ROUND_TRIP_NOMINAL_NS,
                "tolerance_ns": ROUND_TRIP_TOLERANCE_NS,
                "accepted_minimum_ns": ROUND_TRIP_MIN_NS,
                "tcp_connect_ns": derived_timings["tcp_connect_ns"],
                "matching_irc_ping_round_trip_ns": derived_timings["ping_round_trip_ns"],
                "minimum_rationale": "15 ms netem egress delay on both directions; 5 ms tolerance for clock granularity and scheduling",
            },
            "client_result": client_result,
            "endpoint_snapshot": endpoint,
            "timings_ns": {field: client_result[field] for field in TIMING_FIELDS},
        }
        return trial, endpoint
    except BaseException:
        control.abort("Armor daemon netem trial failed")
        raise
    finally:
        try:
            measure.cleanup_workers(workers, control)
        finally:
            if daemon is not None:
                daemon.close()


def percentile(values: Sequence[int], fraction: float) -> float:
    require(bool(values), "cannot summarize an empty timing sample")
    require(0 <= fraction <= 1, "percentile fraction must be in [0, 1]")
    ordered = sorted(values)
    rank = (len(ordered) - 1) * fraction
    lower = int(rank)
    upper = min(lower + 1, len(ordered) - 1)
    weight = rank - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def summarize_measured_trials(trials: Sequence[dict[str, Any]], expected_count: int) -> dict[str, Any]:
    measured = [trial for trial in trials if trial.get("measured") is True]
    require(len(measured) == expected_count,
            "measured timing cohort count differs from the requested trial count")
    metrics: dict[str, Any] = {}
    for field in TIMING_FIELDS:
        values = [nonnegative_int(trial["timings_ns"][field], f"{field} timing")
                  for trial in measured]
        metrics[field] = {
            "median_ns": percentile(values, 0.5),
            "p95_ns": percentile(values, 0.95),
            "p99_ns": percentile(values, 0.99),
        }
    return {
        "measured_trials": len(measured),
        "timing_unit": "nanoseconds",
        "quantile_method": "linear interpolation over sorted measured trial values",
        "metrics": metrics,
        "guest_interval_qdisc_drops": sum(
            trial["guest_interval"]["counters"]["qdisc"]["drops"]["delta"]
            for trial in measured
        ),
        "guest_interval_tcp_retrans_segs": sum(
            trial["guest_interval"]["counters"]["tcp_retrans_segs"]["delta"]
            for trial in measured
        ),
    }


def validate_aggregate_evidence(profile: str, summaries: dict[str, dict[str, Any]]) -> None:
    for chain in CHAIN_ORDER:
        summary = summaries[chain]
        drops = summary["guest_interval_qdisc_drops"]
        retransmits = summary["guest_interval_tcp_retrans_segs"]
        if profile == "clean":
            require(drops == 0, f"clean profile observed loopback qdisc drops for {chain}")
        else:
            if drops <= 0:
                raise InconclusiveEvidence(chain, "loopback qdisc drops", drops)
            if retransmits <= 0:
                raise InconclusiveEvidence(chain, "TCP retransmits", retransmits)


def sanitize_failure(exc: BaseException) -> dict[str, str]:
    detail = "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)[:300]
    if any(secret in detail.upper() for secret in ("-----BEGIN", "PRIVATE KEY", "SECRET_KEY")):
        detail = "details suppressed"
    return {"type": type(exc).__name__, "message": detail or "no details"}


def mark_failure(report: dict[str, Any], stage: dict[str, Any], exc: BaseException,
                 status: str) -> None:
    report["status"] = status
    report["failure_stage_index"] = stage.get("stage_index")
    report["failure"] = {
        **stage,
        **sanitize_failure(exc),
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--scratch-dir", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILE_CHOICES, required=True)
    parser.add_argument("--trials", type=int, default=100)
    args = parser.parse_args(argv)
    require(args.trials >= 10, "--trials must be at least 10")
    return args


def require_platform() -> None:
    require(sys.platform.startswith("linux") and Path("/proc/net/snmp").is_file(),
            "Linux /proc/net/snmp is required for loopback netem measurements")
    require(hasattr(ssl.SSLContext, "_msg_callback"),
            "CPython SSLContext._msg_callback is required for wire group verification")
    require(hasattr(ssl.SSLSocket, "get_unverified_chain")
            and hasattr(ssl.SSLSocket, "get_verified_chain"),
            "CPython presented and verified TLS chain accessors are required")


def main() -> int:
    args = parse_args()
    planned_trials = build_trial_plan(args.trials)
    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "armor_daemon_netem",
        "status": "running",
        "failure_stage_index": None,
        "failure": None,
        "provenance": {},
        "profile": {
            "name": args.profile,
            "interface": "lo",
            "only_interface": "lo",
            "expected_root_kind": "netem",
            "expected_delay_ms": 15,
            "expected_random_loss_fraction": EXPECTED_LOSS[args.profile],
            "tls_server_name": measure.TLS_NAME,
            "irc_server_name": measure.SERVER_NAME,
            "tls_version": "TLSv1.3",
            "alpn": measure.ALPN,
            "server_group": {
                "name": HYBRID_GROUP["name"],
                "config_name": HYBRID_GROUP["config_name"],
                "id": HYBRID_GROUP["id"],
            },
            "guest_counter_scope": "loopback qdisc and guest-wide Tcp RetransSegs over connect, verified TLS, IRC 001 and exact PONG",
            "round_trip_sanity": {
                "nominal_minimum_ns": ROUND_TRIP_NOMINAL_NS,
                "tolerance_ns": ROUND_TRIP_TOLERANCE_NS,
                "accepted_minimum_ns": ROUND_TRIP_MIN_NS,
                "profiles": list(PROFILE_CHOICES),
                "applied_to": ["tcp_connect_ns", "ping_round_trip_ns"],
                "rationale": "15 ms netem egress delay on both directions; 5 ms tolerance for clock granularity and scheduling",
            },
        },
        "units": {
            "timings": "nanoseconds from time.monotonic_ns",
            "tc": "cumulative root qdisc counters",
            "tcp_retrans_segs": "guest-wide cumulative Linux /proc/net/snmp Tcp: RetransSegs",
        },
        "trial_plan": {
            "measured_trials_per_chain": args.trials,
            "chains": list(CHAIN_ORDER),
            "warmups_per_chain_excluded": 1,
            "measured_order": "alternating short/long-mldsa65 and long-mldsa65/short pairs",
            "fresh_daemon_and_client_context_per_trial": True,
            "planned_trial_count": len(planned_trials),
            "ordered_trials": planned_trials,
        },
        "progress": {
            "completed_warmups": 0,
            "planned_warmups": len(CHAIN_ORDER),
            "completed_measured_trials": 0,
            "planned_measured_trials": 2 * args.trials,
        },
        "chain_manifests": {},
        "warmups": [],
        "trials": [],
        "chain_summaries": {},
    }
    stage: dict[str, Any] = {"stage": "preflight", "stage_index": None}
    exit_code = 1
    try:
        require_platform()

        binary = args.binary.resolve(strict=True)
        require(binary.is_file() and os.access(binary, os.X_OK), "daemon binary is not executable")
        openssl = measure.resolve_openssl(args.openssl)
        scratch_parent = args.scratch_dir.resolve(strict=True)
        require(scratch_parent.is_dir(), "--scratch-dir must be an existing directory")
        tc = locate_tc()
        os.environ["OPENSSL_CONF"] = "/dev/null"
        tc_version = tc_version_text(tc)

        daemon_hash = measure.sha256(binary)
        openssl_hash = measure.sha256(Path(openssl))
        daemon_version = measure.version_text(binary)
        openssl_result = subprocess.run((openssl, "version"), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        timeout=10, text=True)
        require(openssl_result.returncode == 0 and not openssl_result.stderr,
                "could not identify the requested OpenSSL executable")
        openssl_version = openssl_result.stdout.strip()
        report["provenance"] = {
            "host": platform.node(),
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "kernel": platform.release(),
            "tc_version": tc_version,
            "python_version": sys.version.split()[0],
            "python_openssl_version": ssl.OPENSSL_VERSION,
            "openssl_binary": Path(openssl).name,
            "openssl_sha256": openssl_hash,
            "openssl_version": openssl_version,
            "openssl_config": os.environ["OPENSSL_CONF"],
            "daemon_binary": binary.name,
            "daemon_sha256": daemon_hash,
            "daemon_version": daemon_version,
        }

        network_profile = inspect_profile(args.profile, tc=tc)
        initial_snapshot = read_guest_snapshot(
            args.profile,
            network_profile["qdisc"]["identity"],
            network_profile["lo_mtu_bytes"],
            tc=tc,
        )
        assert_queue_empty(initial_snapshot)
        report["profile"].update({
            "mtu_bytes": network_profile["lo_mtu_bytes"],
            "tc_settings": network_profile["qdisc"]["settings"],
            "tc_command": [tc, *TC_COMMAND],
        })

        with tempfile.TemporaryDirectory(prefix="armor-daemon-netem-", dir=scratch_parent) as temporary:
            root = Path(temporary)
            identities: dict[str, tuple[tuple[Path, Path], Path, bytes, tuple[bytes, ...],
                                        tuple[bytes, ...], dict[str, Any]]] = {}
            for identity_index, chain_label in enumerate(CHAIN_ORDER):
                stage = {"stage": "prepare_identity", "stage_index": identity_index,
                         "chain": chain_label}
                chain_root = root / f"identity-{chain_label}"
                chain_root.mkdir(mode=0o700)
                prepared = measure.prepare_identity(openssl, chain_root, chain_label)
                identity, ca_file, presented, verified, manifest = prepared
                identities[chain_label] = (identity, ca_file, presented[0], presented, verified, manifest)
                report["chain_manifests"][chain_label] = manifest

            previous_snapshot: dict[str, Any] | None = initial_snapshot
            for planned in planned_trials:
                stage = {
                    "stage": planned["phase"],
                    "stage_index": planned["sequence_index"],
                    "sequence_index": planned["sequence_index"],
                    "chain": planned["chain"],
                    "chain_trial_index": planned["chain_trial_index"],
                }
                chain_label = planned["chain"]
                identity, ca_file, leaf_der, presented, verified, manifest = identities[chain_label]
                trial, previous_snapshot = run_trial(
                    binary,
                    root,
                    args.profile,
                    chain_label,
                    identity,
                    ca_file,
                    leaf_der,
                    presented,
                    verified,
                    manifest,
                    network_profile["qdisc"]["identity"],
                    network_profile["lo_mtu_bytes"],
                    previous_snapshot,
                    measured=planned["measured"],
                    sequence_index=planned["sequence_index"],
                    chain_trial_index=planned["chain_trial_index"],
                )
                if planned["measured"]:
                    report["trials"].append(trial)
                    report["progress"]["completed_measured_trials"] += 1
                else:
                    trial["excluded_from_summary"] = True
                    report["warmups"].append(trial)
                    report["progress"]["completed_warmups"] += 1

        stage = {"stage": "summarize", "stage_index": len(planned_trials)}
        summaries: dict[str, dict[str, Any]] = {}
        for chain_label in CHAIN_ORDER:
            chain_trials = [trial for trial in report["trials"] if trial["chain"] == chain_label]
            summaries[chain_label] = summarize_measured_trials(chain_trials, args.trials)
        report["chain_summaries"] = summaries
        require(len(report["warmups"]) == len(CHAIN_ORDER),
                "measurement did not complete exactly one excluded warm-up per chain")
        require(len(report["trials"]) == 2 * args.trials,
                "measurement did not complete the fixed measured trial count")

        stage = {"stage": "artifact_verification", "stage_index": len(planned_trials)}
        require(measure.sha256(binary) == daemon_hash, "daemon binary changed during measurement")
        require(measure.sha256(Path(openssl)) == openssl_hash,
                "OpenSSL executable changed during measurement")

        stage = {"stage": "aggregate_evidence", "stage_index": len(planned_trials)}
        try:
            validate_aggregate_evidence(args.profile, summaries)
        except InconclusiveEvidence as exc:
            chain_plan = [item for item in planned_trials
                          if item["measured"] and item["chain"] == exc.chain]
            last_chain_trial = chain_plan[-1]
            stage = {
                "stage": "aggregate_evidence",
                "stage_index": last_chain_trial["sequence_index"],
                "sequence_index": last_chain_trial["sequence_index"],
                "chain": exc.chain,
                "chain_trial_index": last_chain_trial["chain_trial_index"],
                "evidence": exc.evidence,
            }
            raise
        report["status"] = "passed"
        report["failure_stage_index"] = None
        report["failure"] = None
        exit_code = 0
    except InconclusiveEvidence as exc:
        mark_failure(report, stage, exc, "inconclusive")
        exit_code = 2
    except KeyboardInterrupt as exc:
        mark_failure(report, stage, exc, "interrupted")
        exit_code = 130
    except Exception as exc:
        mark_failure(report, stage, exc, "failed")
        exit_code = 1
    print(json.dumps(report, separators=(",", ":"), sort_keys=True))
    return exit_code


def _interrupt_handler(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    import signal

    signal.signal(signal.SIGTERM, _interrupt_handler)
    raise SystemExit(main())
