#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure delayed loopback QUIC interop with the pinned quic-go proof peer.

Each case uses a private directory below ``.zig-cache/rmap-quic-proof``. The
optional existing loss relay sits between the Armor client and this shaper;
the shaper then forwards to the disposable Go peer. It adds 45 ms in each
direction and serializes whole UDP payloads at 512 kbit/s uplink and 1 Mbit/s
downlink. The reported client duration starts at the first client Initial seen
by the shaper and ends when the existing proof runner returns after verifying
the stream response FIN; it excludes peer launch and peer acknowledgement.
Use --issuer mixed-ecdsa-mldsa65 to exercise an ML-DSA-65 intermediate
under an ECDSA P-256 root with the same proof, staple and network settings.

Example::

    python3 -B tools/armor_quic_shaped_interop.py \
      --client /path/to/armor-quic-proof-client \
      --go .zig-cache/rmap-bogo/go/bin/go
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Deque

import armor_quic_pq_peers as pq
import armor_quic_proof_interop as proof

SCRATCH = proof.SCRATCH
SCHEME_ID = 0x0905
ISSUERS = ("mldsa65", "mixed-ecdsa-mldsa65")
OCSP_MODE = "valid"
PROPAGATION_NS = 45_000_000
UPLINK_BPS = 512_000
DOWNLINK_BPS = 1_000_000
CASE_DEADLINE_NS = 20_000_000_000
MAX_RX_DATAGRAMS = 4096
MAX_RX_BYTES = 16 * 1024 * 1024
MAX_UDP_PAYLOAD = 65535
ACK = "ACK accept"

# transport, shaping enabled, loss enabled. The no-shaper baseline still uses
# the same one-socket loopback forwarding path with zero added delay/rate cap.
CASE_MATRIX = tuple(
    (transport, shaped, loss)
    for transport in ("direct", "retry")
    for shaped, loss in ((False, False), (True, False), (True, True))
)


class ShaperFailure(proof.HarnessFailure):
    pass


def require(condition: bool, message: str, detail: str = "") -> None:
    proof.require(condition, message, detail)


def serialization_ns(payload_bytes: int, bits_per_second: int) -> int:
    require(payload_bytes > 0, "cannot serialize an empty UDP payload")
    require(bits_per_second > 0, "serialization rate must be positive")
    return (8_000_000_000 * payload_bytes + bits_per_second - 1) // bits_per_second


def check_transport_observation(transport: str, retry_packets: int,
                                token_initial_datagrams: int) -> None:
    require(transport in ("direct", "retry"), "unknown QUIC transport mode", transport)
    require(type(retry_packets) is int and retry_packets >= 0,
            "Retry packet observation count was invalid", repr(retry_packets))
    require(type(token_initial_datagrams) is int and token_initial_datagrams >= 0,
            "token-bearing Initial observation count was invalid", repr(token_initial_datagrams))
    if transport == "direct":
        require(retry_packets == 0, "direct peer unexpectedly emitted a QUIC Retry packet")
        require(token_initial_datagrams == 0, "direct client unexpectedly sent a token-bearing Initial")
    else:
        require(retry_packets >= 1, "Retry peer emitted no QUIC Retry packet on the wire")
        require(token_initial_datagrams >= 1,
                "client did not send a token-bearing Initial after QUIC Retry")


@dataclass
class DirectionStats:
    rx_datagrams: int = 0
    rx_bytes: int = 0
    tx_datagrams: int = 0
    tx_bytes: int = 0
    min_residence_ns: int | None = None
    max_residence_ns: int | None = None
    min_spacing_slack_ns: int | None = None
    peak_queued_datagrams: int = 0
    peak_queued_bytes: int = 0
    pending_bytes: int = 0
    previous_due_ns: int | None = None
    previous_actual_send_ns: int | None = None


def direction_summary(stats: DirectionStats) -> dict[str, int | None]:
    return {
        "rx_datagrams": stats.rx_datagrams,
        "rx_bytes": stats.rx_bytes,
        "tx_datagrams": stats.tx_datagrams,
        "tx_bytes": stats.tx_bytes,
        "min_residence_ns": stats.min_residence_ns,
        "max_residence_ns": stats.max_residence_ns,
        "min_spacing_slack_ns": stats.min_spacing_slack_ns,
        "peak_queued_datagrams": stats.peak_queued_datagrams,
        "peak_queued_bytes": stats.peak_queued_bytes,
        "pending_bytes": stats.pending_bytes,
    }


@dataclass(frozen=True)
class QueuedDatagram:
    payload: bytes
    arrival_ns: int
    due_ns: int
    serialization_ns: int


class LoopbackShaper:
    """Full-duplex IPv4 loopback UDP shaper with one pinned client tuple."""

    def __init__(self, server_port: int, *, shaped: bool):
        require(sys.platform.startswith("linux"), "shaped QUIC interop is limited to Linux loopback")
        require(1 <= server_port <= 65535, "Go peer announced an invalid UDP port")
        self.server_address = ("127.0.0.1", server_port)
        self.shaped = shaped
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.setblocking(False)
        bound = self.socket.getsockname()
        require(bound[0] == "127.0.0.1", "QUIC shaper did not bind an IPv4 loopback address")
        self.address = ("127.0.0.1", bound[1])

        self.client_address: tuple[str, int] | None = None
        self._queues: dict[str, Deque[QueuedDatagram]] = {
            "client_to_go": deque(),
            "go_to_client": deque(),
        }
        self.stats = {direction: DirectionStats() for direction in self._queues}
        self._stop_requested = threading.Event()
        self._thread: threading.Thread | None = None
        self._deadline_ns: int | None = None
        self._error: str | None = None
        self._first_client_initial_ns: int | None = None
        self._rx_datagrams_total = 0
        self._rx_bytes_total = 0
        self._tails_datagrams = 0
        self._tails_bytes = 0
        self.retry_wire_packets = 0
        self.client_token_initial_datagrams = 0

    @property
    def first_client_initial_ns(self) -> int | None:
        return self._first_client_initial_ns

    @property
    def tails(self) -> tuple[int, int]:
        return self._tails_datagrams, self._tails_bytes

    def start(self) -> None:
        require(self._thread is None, "QUIC shaper was started more than once")
        self._deadline_ns = time.monotonic_ns() + CASE_DEADLINE_NS
        self._thread = threading.Thread(target=self._run, name="armor-quic-shaped-interop", daemon=False)
        self._thread.start()

    def _direction_for(self, source: tuple[str, int]) -> str:
        if source == self.server_address:
            require(self.client_address is not None,
                    "Go peer sent a UDP datagram before the shaper pinned its client")
            return "go_to_client"
        require(source[0] == "127.0.0.1", "QUIC shaper received a non-loopback client datagram", repr(source))
        if self.client_address is None:
            self.client_address = source
        else:
            require(source == self.client_address, "QUIC shaper observed a second client tuple", repr(source))
        return "client_to_go"

    def _inspect(self, direction: str, payload: bytes, now_ns: int) -> None:
        packets = pq.parse_v1_datagram(payload)
        if direction == "client_to_go":
            initial_packets = [packet for packet in packets if packet.kind == "initial"]
            if initial_packets and self._first_client_initial_ns is None:
                self._first_client_initial_ns = now_ns
            if any(packet.initial_token_bytes > 0 for packet in initial_packets):
                self.client_token_initial_datagrams += 1
        else:
            self.retry_wire_packets += sum(packet.kind == "retry" for packet in packets)

    def _enqueue(self, direction: str, payload: bytes, arrival_ns: int) -> None:
        self._rx_datagrams_total += 1
        self._rx_bytes_total += len(payload)
        if self._rx_datagrams_total > MAX_RX_DATAGRAMS or self._rx_bytes_total > MAX_RX_BYTES:
            self._tails_datagrams += 1
            self._tails_bytes += len(payload)
            raise ShaperFailure("QUIC shaper exceeded its total packet or byte bound")

        self._inspect(direction, payload, arrival_ns)
        stats = self.stats[direction]
        stats.rx_datagrams += 1
        stats.rx_bytes += len(payload)
        propagation = PROPAGATION_NS if self.shaped else 0
        bps = UPLINK_BPS if direction == "client_to_go" else DOWNLINK_BPS
        serial = serialization_ns(len(payload), bps) if self.shaped else 0
        earliest = arrival_ns + propagation
        if stats.previous_due_ns is not None:
            earliest = max(earliest, stats.previous_due_ns)
        due_ns = earliest + serial
        stats.previous_due_ns = due_ns

        queue = self._queues[direction]
        queue.append(QueuedDatagram(payload, arrival_ns, due_ns, serial))
        stats.pending_bytes += len(payload)
        stats.peak_queued_datagrams = max(stats.peak_queued_datagrams, len(queue))
        stats.peak_queued_bytes = max(stats.peak_queued_bytes, stats.pending_bytes)

    def _head_target(self, direction: str) -> int:
        item = self._queues[direction][0]
        previous_send = self.stats[direction].previous_actual_send_ns
        if previous_send is None:
            return item.due_ns
        return max(item.due_ns, previous_send + item.serialization_ns)

    def _send_due(self, direction: str, now_ns: int) -> bool:
        queue = self._queues[direction]
        if not queue or self._head_target(direction) > now_ns:
            return False
        item = queue[0]
        destination = self.server_address if direction == "client_to_go" else self.client_address
        require(destination is not None, "QUIC shaper had no destination for a queued datagram")
        sent = self.socket.sendto(item.payload, destination)
        actual_send_ns = time.monotonic_ns()
        require(sent == len(item.payload), "QUIC shaper did not forward a UDP payload byte-for-byte")

        stats = self.stats[direction]
        if stats.previous_actual_send_ns is not None:
            slack = actual_send_ns - stats.previous_actual_send_ns - item.serialization_ns
            stats.min_spacing_slack_ns = slack if stats.min_spacing_slack_ns is None else min(
                stats.min_spacing_slack_ns, slack
            )
            require(slack >= 0, "QUIC shaper emitted a packet before its serialization spacing")
        residence = actual_send_ns - item.arrival_ns
        stats.min_residence_ns = residence if stats.min_residence_ns is None else min(
            stats.min_residence_ns, residence
        )
        stats.max_residence_ns = residence if stats.max_residence_ns is None else max(
            stats.max_residence_ns, residence
        )
        stats.tx_datagrams += 1
        stats.tx_bytes += sent
        stats.previous_actual_send_ns = actual_send_ns
        stats.pending_bytes -= len(item.payload)
        queue.popleft()
        return True

    def _record_tails(self) -> None:
        for direction, queue in self._queues.items():
            self._tails_datagrams += len(queue)
            self._tails_bytes += sum(len(item.payload) for item in queue)
            queue.clear()
            self.stats[direction].pending_bytes = 0

    def _run(self) -> None:
        selector: selectors.BaseSelector | None = None
        try:
            selector = selectors.DefaultSelector()
            selector.register(self.socket, selectors.EVENT_READ)
            assert self._deadline_ns is not None
            while True:
                now_ns = time.monotonic_ns()
                if now_ns >= self._deadline_ns:
                    self._record_tails()
                    raise ShaperFailure("QUIC shaper reached the 20-second case deadline")

                ready: list[tuple[int, str]] = []
                for direction, queue in self._queues.items():
                    if queue:
                        target = self._head_target(direction)
                        if target <= now_ns:
                            ready.append((target, direction))
                if ready:
                    _target, direction = min(ready)
                    self._send_due(direction, now_ns)
                    continue
                if self._stop_requested.is_set() and all(not queue for queue in self._queues.values()):
                    return

                next_ns = min(
                    [self._head_target(direction) for direction, queue in self._queues.items() if queue]
                    + [self._deadline_ns]
                )
                # Poll briefly so stop requests wake an otherwise idle selector
                # without adding a second wakeup socket to the one-socket path.
                timeout = min(0.05, max(0.0, (next_ns - now_ns) / 1_000_000_000))
                events = selector.select(timeout)
                if not events:
                    continue
                for _key, _mask in events:
                    while True:
                        try:
                            payload, source = self.socket.recvfrom(MAX_UDP_PAYLOAD)
                        except BlockingIOError:
                            break
                        require(payload, "QUIC shaper received an empty UDP payload")
                        direction = self._direction_for(source)
                        self._enqueue(direction, payload, time.monotonic_ns())
        except BaseException as exc:
            self._record_tails()
            self._error = f"{type(exc).__name__}: {exc}"
        finally:
            if selector is not None:
                selector.close()

    def stop(self) -> None:
        if self._thread is None:
            self.socket.close()
            return
        self._stop_requested.set()
        self._thread.join(timeout=CASE_DEADLINE_NS / 1_000_000_000 + 1.0)
        try:
            require(not self._thread.is_alive(), "QUIC shaper did not join before its deadline")
            require(self._error is None, "QUIC shaper failed", self._error or "")
            require(self._tails_datagrams == 0 and self._tails_bytes == 0,
                    "QUIC shaper stopped with unforwarded tail datagrams",
                    f"datagrams={self._tails_datagrams}, bytes={self._tails_bytes}")
        finally:
            self.socket.close()

    def check(self, transport: str) -> None:
        check_transport_observation(transport, self.retry_wire_packets, self.client_token_initial_datagrams)
        for direction, stats in self.stats.items():
            require(stats.rx_datagrams > 0 and stats.tx_datagrams > 0,
                    "QUIC shaper did not observe traffic in both directions", direction)
            require(stats.rx_datagrams == stats.tx_datagrams and stats.rx_bytes == stats.tx_bytes,
                    "QUIC shaper did not forward every received datagram byte-for-byte",
                    f"{direction}: rx={stats.rx_datagrams}/{stats.rx_bytes}, tx={stats.tx_datagrams}/{stats.tx_bytes}")
            if self.shaped:
                require(stats.min_residence_ns is not None and stats.min_residence_ns >= PROPAGATION_NS,
                        "QUIC shaper observed a send before the configured one-way propagation delay",
                        f"{direction}: min_residence_ns={stats.min_residence_ns}")
                require(stats.min_spacing_slack_ns is None or stats.min_spacing_slack_ns >= 0,
                        "QUIC shaper observed negative packet serialization spacing", direction)

    def report(self, transport: str, *, loss: bool, initial_to_return_ns: int) -> dict[str, object]:
        return {
            "transport": transport,
            "shaped": self.shaped,
            "loss": loss,
            "first_client_initial_to_run_client_return_ns": initial_to_return_ns,
            "retry_wire_packets": self.retry_wire_packets,
            "client_token_initial_datagrams": self.client_token_initial_datagrams,
            "directions": {name: direction_summary(stats) for name, stats in self.stats.items()},
            "tail_datagrams": self._tails_datagrams,
            "tail_bytes": self._tails_bytes,
        }


def run_case(client: Path, peer_binary: Path, case_dir: Path, transport: str,
             shaped: bool, loss: bool, *, issuer: str) -> dict[str, object]:
    root_der = case_dir / "root.der"
    log = case_dir / "go-peer.log"
    with proof.PeerProcess(peer_binary, root_der, SCHEME_ID, issuer, "accept", transport,
                           OCSP_MODE, log) as peer:
        port = peer.wait_ready()
        require(root_der.is_file(), "Go peer did not write its public trust root", str(log))
        require(1 <= root_der.stat().st_size <= 16384,
                "Go peer public root DER had an invalid size", str(log))

        shaper = LoopbackShaper(port, shaped=shaped)
        relay: pq.LoopbackLossRelay | None = None
        report: dict | None = None
        client_return_ns: int | None = None
        client_run_started_ns: int | None = None
        failure: BaseException | None = None
        cleanup_errors: list[str] = []
        try:
            shaper.start()
            front_port = shaper.address[1]
            if loss:
                relay = pq.LoopbackLossRelay(shaper.address[1])
                relay.start()
                front_port = relay.address[1]

            client_run_started_ns = time.monotonic_ns()
            proof.run_client(client, front_port, root_der, SCHEME_ID, issuer, "accept", transport,
                             OCSP_MODE, case_dir / "good-ocsp.der")
            client_return_ns = time.monotonic_ns()
            report = peer.finish(ACK)
            proof.check_accepted_report(report, SCHEME_ID, issuer, transport, OCSP_MODE)
        except BaseException as exc:
            failure = exc
        finally:
            try:
                shaper.stop()
            except BaseException as exc:
                cleanup_errors.append(f"shaper cleanup {type(exc).__name__}")
            if relay is not None:
                try:
                    relay.stop()
                except BaseException as exc:
                    cleanup_errors.append(f"loss relay cleanup {type(exc).__name__}")

        if failure is not None:
            now_ns = time.monotonic_ns()
            diagnostics = {
                "issuer": issuer,
                "error_name": type(failure).__name__,
                "client_run_elapsed_ns": now_ns - client_run_started_ns if client_run_started_ns else None,
                "first_initial_to_failure_ns": (
                    now_ns - shaper.first_client_initial_ns if shaper.first_client_initial_ns is not None else None
                ),
                "shaper_error_name": shaper._error.split(":", 1)[0] if shaper._error else None,
                "shaper_directions": {name: direction_summary(stats) for name, stats in shaper.stats.items()},
                "tails": shaper.tails,
                "loss_relay": relay.summary(transport, "quic-go") if relay is not None else None,
            }
            print("CASE DIAGNOSTIC " + json.dumps(diagnostics, sort_keys=True))
            if isinstance(failure, subprocess.TimeoutExpired):
                failure_message = "Armor proof client timed out at the 20-second bound"
            else:
                failure_message = f"case failed with {type(failure).__name__}"
            if cleanup_errors:
                failure_message += "; " + "; ".join(cleanup_errors)
            raise ShaperFailure(failure_message)
        if cleanup_errors:
            raise ShaperFailure("; ".join(cleanup_errors))
        require(client_return_ns is not None, "Armor proof runner returned no completion time")
        require(report is not None, "Go proof peer returned no accepted report")
        first_initial_ns = shaper.first_client_initial_ns
        require(first_initial_ns is not None, "shaper did not observe the first client Initial")
        initial_to_return_ns = client_return_ns - first_initial_ns
        require(0 < initial_to_return_ns <= CASE_DEADLINE_NS,
                "client Initial-to-FIN timing exceeded the 20-second case bound",
                f"duration_ns={initial_to_return_ns}")
        shaper.check(transport)
        relay_summary: str | None = None
        if relay is not None:
            try:
                relay.check(transport)
            except RuntimeError as exc:
                raise ShaperFailure(f"quic-go {transport} loss relay evidence failed: {exc}") from exc
            relay_summary = relay.summary(transport, "quic-go")
        result = shaper.report(transport, loss=loss, initial_to_return_ns=initial_to_return_ns)
        result["issuer"] = issuer
        result["loss_relay_summary"] = relay_summary
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path,
                        help="native Armor QUIC proof client executable")
    parser.add_argument("--go", default="go", help="Go 1.27.5 executable or PATH name")
    parser.add_argument("--go-cache", type=Path, help="optional Go build cache directory")
    parser.add_argument("--issuer", choices=ISSUERS, default="mldsa65",
                        help="certificate issuer profile, with a valid OCSP staple")
    args = parser.parse_args()

    client = proof.resolve_executable(args.client, "Armor QUIC proof client")
    go = proof.resolve_executable(args.go, "Go executable")
    go_cache = args.go_cache.resolve() if args.go_cache is not None else None
    require(proof.GO_SOURCE.is_file(), "independent Go QUIC peer source is missing")
    proof.available_port()
    require(client.is_file(), "Armor QUIC proof client does not exist", str(client))

    SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
    if go_cache is not None:
        go_cache.mkdir(mode=0o700, parents=True, exist_ok=True)

    old_umask = os.umask(0o077)
    try:
        env = proof.go_environment(go_cache)
        print(proof.validate_go(go, env))
        with tempfile.TemporaryDirectory(prefix="armor-quic-shaped-", dir=SCRATCH) as temp:
            work = Path(temp)
            module = work / "go-module"
            peer_binary = work / "armor_quic_proof_peer"
            proof.write_pinned_module(module)
            proof.build_peer(go, peer_binary, module, env)

            passed = 0
            failures: list[str] = []
            for index, (transport, shaped, loss) in enumerate(CASE_MATRIX):
                shape_label = "shaped" if shaped else "unshaped"
                loss_label = "loss" if loss else "no-loss"
                label = f"{args.issuer}/{transport}/{shape_label}/{loss_label}"
                with tempfile.TemporaryDirectory(prefix=f"case-{index:02d}-", dir=work) as case_temp:
                    try:
                        result = run_case(client, peer_binary, Path(case_temp), transport, shaped, loss,
                                          issuer=args.issuer)
                        print("PASS Armor QUIC shaped interop " + json.dumps(result, sort_keys=True))
                        passed += 1
                    except (proof.HarnessFailure, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                        failures.append(f"{label}: {exc}")
                        print(f"FAIL {label}: {exc}")

            if failures or passed != len(CASE_MATRIX):
                raise ShaperFailure(
                    f"measured QUIC interop passed {passed}/{len(CASE_MATRIX)} cases; "
                    f"{len(failures)} failed\n" + "\n".join(failures)
                )
            print("PASS measured delayed QUIC interop: direct and Retry, each unshaped, shaped, and shaped with loss")
    finally:
        os.umask(old_umask)


def handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        # Reuse the proof driver's command helper with the requested 20-second
        # Zig handshake and stream bound; the pinned Go peer keeps its 12-second
        # stream idle bound in its own source.
        proof.CLIENT_TIMEOUT = 20.0
        main()
    except KeyboardInterrupt:
        sys.exit("FAIL measured delayed QUIC interop: interrupted; local peers were stopped")
    except (proof.HarnessFailure, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL measured delayed QUIC interop: {exc}")
