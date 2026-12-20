#!/usr/bin/env python3
"""Compare verified Armor handshakes against loopback OpenSSL and SunJSSE.

Run with python3 -B tools/armor_flight_measure.py PATH_TO_ARMOR. The JSON
report contains counts and environment metadata. Disposable test credentials
are removed on exit and the relay never saves TLS payloads.
Cold CLI time includes process startup, local relay and shutdown. TCP_INFO
counts data segments seen by the receiving Linux socket, after any coalescing.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

from armor_pq_interop import ROOT, address, authority, check, leaf, process, run, run_json, until

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "armor_flight_cases.json"


@contextlib.contextmanager
def peer(work, implementation, group, suite, cert, key):
    log = work / "peer.log"
    if implementation == "SunJSSE":
        args = ("java", "-cp", work, "ArmorJssePeer", cert, work / "peer.pk8", group)
    else:
        addr = address()
        args = ("openssl", "s_server", "-accept", addr, "-cert", cert, "-key", key,
                "-tls1_3", "-groups", group, "-ciphersuites", suite, "-www", "-no_ticket")
    with process(log, *args) as proc:
        until(proc, log, b"ACCEPT")
        if implementation == "SunJSSE":
            addr = "127.0.0.1:" + log.read_text().split("ACCEPT ")[1].split()[0]
        yield addr, log


def segments(sock):
    # Linux UAPI struct tcp_info.tcpi_data_segs_in. Shorter older layouts
    # and other operating systems report unavailable rather than an estimate.
    if sys.platform != "linux" or not hasattr(socket, "TCP_INFO"):
        return None
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    return struct.unpack_from("=I", info, 152)[0] if len(info) >= 156 else None


class Flight:
    """Count framed records incrementally. Retain at most the header."""
    def __init__(self):
        self.header = bytearray()
        self.remaining = self.records = self.size = 0

    def add(self, data):
        self.size += len(data)
        pos = 0
        while pos < len(data):
            if self.remaining == 0:
                n = min(len(data) - pos, 5 - len(self.header))
                self.header.extend(data[pos:pos+n])
                pos += n
                if len(self.header) < 5:
                    return
                self.remaining = int.from_bytes(self.header[3:], "big")
                self.records += 1
                self.header.clear()
            n = min(self.remaining, len(data) - pos)
            self.remaining -= n
            pos += n

    def complete(self):
        return self.records > 0 and not self.header and self.remaining == 0


def trial(cmd, addr, delay_ms=0, rate_bytes_s=None, flight_cap=None):
    check(delay_ms >= 0 and (rate_bytes_s is None or rate_bytes_s > 0), "invalid flight profile")
    check(flight_cap is None or flight_cap > 0, "invalid flight cap")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        local = f"127.0.0.1:{listener.getsockname()[1]}"
        start = time.monotonic_ns()
        with subprocess.Popen([*cmd, "-connect", local], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as client:
            try:
                incoming, _ = listener.accept()
                with incoming, socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), 8) as server:
                    incoming.settimeout(8)
                    hello, response = Flight(), Flight()
                    flight_started, flight_bytes = [None, None], [0, 0]
                    hello_segments = None
                    totals = [0, 0]
                    phase = 0
                    sockets = (incoming, server)
                    while True:
                        check(time.monotonic_ns() - start < 12_000_000_000, "relay deadline")
                        ready = select.select(sockets, [], [], 8)[0]
                        check(ready, "relay timeout")
                        source = ready[0]
                        direction = int(source is server)
                        try:
                            data = source.recv(65536)
                        except ConnectionResetError:
                            if phase < 2:
                                raise
                            break
                        if not data:
                            break
                        read_ns = time.monotonic_ns()
                        totals[direction] += len(data)
                        if phase == 0 and direction == 1:
                            check(hello.complete(), "incomplete ClientHello flight")
                            hello_segments = segments(incoming)
                            phase = 1
                        if phase == 1 and direction == 0:
                            check(response.complete(), "incomplete server flight")
                            phase = 2
                        if phase < 2:
                            (hello, response)[phase].add(data)
                            flight = phase
                            if flight_started[flight] is None:
                                flight_started[flight] = read_ns
                            flight_bytes[flight] += len(data)
                            if flight_cap is not None:
                                check(flight_bytes[flight] <= flight_cap, "measured first flight exceeded cap")
                            if delay_ms or rate_bytes_s is not None:
                                check(flight_bytes[flight] <= 64 * 1024, "measured first flight exceeded 64 KiB")
                                due_ns = flight_started[flight] + delay_ms * 1_000_000
                                if rate_bytes_s is not None:
                                    due_ns += (flight_bytes[flight] * 1_000_000_000 + rate_bytes_s - 1) // rate_bytes_s
                                check(due_ns <= start + 12_000_000_000, "flight wait exceeds relay budget")
                                time.sleep(max(0, due_ns - time.monotonic_ns()) / 1e9)
                        try:
                            sockets[1-direction].sendall(data)
                        except (BrokenPipeError, ConnectionResetError):
                            # Post-Finished tickets/close can race the CLI exit.
                            if phase < 2:
                                raise
                            break
                # Bound the wait independently of the relay deadline. wait4 gives
                # this one child’s CPU and peak resident set, excluding the peer.
                while True:
                    pid, status, usage = os.wait4(client.pid, os.WNOHANG)
                    if pid:
                        break
                    check(time.monotonic_ns() - start < 15_000_000_000, "client deadline")
                    time.sleep(0.0002)
                client.returncode = os.waitstatus_to_exitcode(status)
                elapsed = time.monotonic_ns() - start
                stdout, stderr = client.communicate()
                check(client.returncode == 0 and not stderr and phase == 2, "incomplete verified handshake", stderr)
                check(hello_segments is None or hello_segments > 0, "missing data segments")
                return json.loads(stdout), {
                    "hello_wire_bytes": hello.size, "hello_records": hello.records,
                    "hello_tcp_data_segments": hello_segments,
                    "server_first_wire_bytes": response.size, "server_first_records": response.records,
                    "client_wire_bytes": totals[0], "server_wire_bytes": totals[1],
                    "cli_elapsed_us": elapsed // 1000, "cli_cpu_us": round((usage.ru_utime + usage.ru_stime) * 1e6),
                    "cli_peak_rss_kib": usage.ru_maxrss if sys.platform == "linux" else None,
                }
            finally:
                if client.returncode is None:
                    client.kill()


def summary(samples):
    result = {}
    for field in samples[0]:
        values = sorted(row[field] for row in samples if row[field] is not None)
        result[field] = {f"p{p}": values[math.ceil(p * len(values) / 100) - 1]
                         for p in (50, 95, 99)} if values else None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--build-mode", default="unspecified", choices=("debug", "safe", "fast", "small"))
    args = parser.parse_args()
    if not 1 <= args.repeat <= 1000 or not 0 <= args.warmup <= 100:
        parser.error("repeat must be 1..1000 and warmup 0..100")
    fixture = json.loads(MANIFEST.read_bytes())
    check(fixture["schema_version"] == 1, "unsupported fixture")
    versions = {"OpenSSL": run("openssl", "version").strip(), "SunJSSE": run("java", "-version").splitlines()[0]}
    with args.armor.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    report = {"schema_version": 1, "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
              "armor_sha256": digest,
              "architecture": platform.machine(), "os": platform.system(), "kernel": platform.release(),
              "build_mode": args.build_mode, "versions": versions, "warmup": args.warmup,
              "repeat": args.repeat, "cases": []}
    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-flights-", dir=cache) as tmp:
        work = Path(tmp)
        ca = authority("openssl", work, fixture["authority"])
        cert, key = leaf("openssl", work, "ED25519", ca)
        run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", key, "-outform", "DER", "-out", work / "peer.pk8")
        run("javac", "-d", work, HERE / "ArmorJssePeer.java")
        for impl in versions:
            for group in fixture["server_groups"]:
                with peer(work, impl, group, fixture["cipher"], cert, key) as (addr, log):
                    verified = 0
                    for profile in fixture["profiles"]:
                        print(f"{impl} / {group} / {profile['name']}", file=sys.stderr)
                        groups = profile["groups"]
                        cmd = [args.armor.resolve(), "s_client", "-json", "-servername", "localhost",
                               "-CAfile", ca[0], "-groups", ":".join(groups)]
                        if "shares" in profile:
                            cmd.extend(("-initial-shares", str(profile["shares"])))
                        case = {"peer": impl, "server_group": group, "profile": profile["name"]}
                        if group not in groups:
                            diag = run_json(*cmd, "-connect", addr, reject=True)
                            check(diag["class"] == "peer_refusal", "strict policy refusal missing", repr(diag))
                            case["refused"] = True
                        else:
                            samples = []
                            for index in range(args.warmup + args.repeat):
                                session, sample = trial(cmd, addr)
                                retry = group not in groups[:profile.get("shares", len(groups))]
                                check(session["protocol"] == fixture["tls_version"] and not session["resumed"]
                                      and session["group"]["name"] == group and session["hello_retry_request"] is retry
                                      and session["cipher"]["name"] == fixture["cipher"]
                                      and session["peer_signature"]["name"] == fixture["proof"]
                                      and session["proof_source"] == "x509", "unexpected session", repr(session))
                                verified += 1
                                if index >= args.warmup:
                                    samples.append(sample)
                            case.update(hrr_count=len(samples) if retry else 0, measurements=summary(samples))
                        report["cases"].append(case)
                    if impl == "SunJSSE":
                        deadline = time.monotonic() + 5
                        while log.read_bytes().count(b"FINISHED") < verified and time.monotonic() < deadline:
                            time.sleep(0.02)
                        check(log.read_bytes().count(b"FINISHED") == verified,
                              "SunJSSE did not confirm every Finished", log.read_text())
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor flights: {exc}")
