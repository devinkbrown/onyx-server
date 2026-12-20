#!/usr/bin/env python3
"""Verify Armor outbound hybrid TLS 1.3 session-ticket resumption with OpenSSL.

This test-only harness builds `armor_resume_client.zig`, starts a disposable
loopback OpenSSL server restricted to X25519MLKEM768, and checks a verified
X.509 connection followed by hybrid PSK-DHE resumption. The serialized ticket
stays in the Zig client's memory and is wiped before it is freed. No daemon,
installed service, production config, or existing interop script is changed.

Usage: python3 -B tools/armor_resume_interop.py [--openssl openssl] [--zig zig]
       python3 -B tools/armor_resume_interop.py --samples N [--warmups W]

The default performs one full/resumed pair. Opt-in samples are bounded to
1..100 measured pairs and 0..20 warmups, with at most 100 pairs total.
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GROUP = "X25519MLKEM768"
MAX_SAMPLES = 100
MAX_WARMUPS = 20
MAX_PAIRS = 100
METRIC_FIELDS = {
    "role",
    "first_flight_bytes",
    "handshake_tls_written_bytes",
    "handshake_tls_read_bytes",
    "post_handshake_read_ahead_bytes",
    "connect_to_handshake_done_ns",
    "connect_to_http_200_body_ns",
}


def check(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def run(*args: str | Path, timeout: float = 30) -> str:
    result = subprocess.run([str(arg) for arg in args], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, text=True)
    if result.returncode != 0:
        # OpenSSL key generation and signing commands do not print key bytes.
        raise RuntimeError(f"command failed ({result.returncode}): {args[0]}\n{result.stdout[-1200:]}")
    return result.stdout


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def build_client(zig: str, work: Path) -> Path:
    client = work / "armor_resume_client"
    build_info = work / "build_info.zig"
    build_info.write_text(
        'pub const git_commit: []const u8 = "armor-resume-interop";\n'
        'pub const version: []const u8 = "0.0.0+armor-resume-interop";\n'
        'pub const windows_rollover_smoke: bool = false;\n',
        encoding="ascii",
    )
    run(
        zig,
        "build-exe",
        "-OReleaseSafe",
        "--dep",
        "onyx_server",
        "-Mroot=tools/armor_resume_client.zig",
        "--dep",
        "build_info",
        "-Monyx_server=src/root.zig",
        f"-Mbuild_info={build_info}",
        "--cache-dir",
        work / "zig-cache",
        f"-femit-bin={client}",
        timeout=120,
    )
    check(client.is_file(), "Zig did not emit the outbound resumption client")
    return client


def make_pki(openssl: str, work: Path) -> tuple[Path, Path, Path]:
    ca_key = work / "ca.key"
    ca_pem = work / "ca.pem"
    ca_der = work / "ca.der"
    leaf_key = work / "leaf.key"
    leaf_csr = work / "leaf.csr"
    leaf_pem = work / "leaf.pem"
    extensions = work / "leaf.ext"

    run(openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", ca_key)
    run(openssl, "req", "-new", "-x509", "-key", ca_key, "-out", ca_pem, "-days", "2",
        "-subj", "/CN=Armor Resume Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run(openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", leaf_key)
    run(openssl, "req", "-new", "-key", leaf_key, "-out", leaf_csr, "-subj", "/CN=localhost")
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\n",
        encoding="ascii",
    )
    run(openssl, "x509", "-req", "-in", leaf_csr, "-CA", ca_pem, "-CAkey", ca_key,
        "-CAcreateserial", "-out", leaf_pem, "-days", "2", "-extfile", extensions)
    run(openssl, "x509", "-in", ca_pem, "-outform", "DER", "-out", ca_der)
    check(ca_der.stat().st_size > 0, "disposable CA DER was not written")
    return ca_der, leaf_pem, leaf_key


def wait_ready(server: subprocess.Popen[bytes], log_path: Path) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError("OpenSSL s_server exited before accepting connections")
        if log_path.exists() and b"ACCEPT" in log_path.read_bytes():
            return
        time.sleep(0.05)
    raise RuntimeError("OpenSSL s_server did not become ready within 10 seconds")


def stop_server(server: subprocess.Popen[bytes], accepted_sessions: int) -> int:
    if server.poll() is None:
        try:
            return server.wait(timeout=12)
        except subprocess.TimeoutExpired:
            server.terminate()
            try:
                server.wait(timeout=2)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=2)
            raise RuntimeError(f"OpenSSL s_server did not finish its {accepted_sessions} accepted sessions")
    return int(server.returncode)


def validate_metric_rows(stderr: str, enabled: bool) -> list[dict[str, int | str]]:
    lines = [line[len("METRIC "):] for line in stderr.splitlines() if line.startswith("METRIC ")]
    if not enabled:
        check(not lines, "Armor client wrote unexpected metric rows in the default run")
        return []
    check(len(lines) == 2, f"expected exactly two metric rows from the pair, got {len(lines)}")

    rows: list[dict[str, int | str]] = []
    for expected_role, line in zip(("full", "resumed"), lines, strict=True):
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Armor client wrote malformed metric JSON: {exc}") from exc
        check(isinstance(row, dict) and set(row) == METRIC_FIELDS, "Armor client metric row has unexpected fields")
        check(row["role"] == expected_role, f"expected {expected_role} metric row in pair")
        for field in METRIC_FIELDS - {"role"}:
            check(type(row[field]) is int and row[field] >= 0, f"invalid {field} metric")
        check(row["first_flight_bytes"] > 0, f"{expected_role} first-flight byte evidence is zero")
        check(row["handshake_tls_written_bytes"] >= row["first_flight_bytes"],
              f"{expected_role} handshake write total is smaller than its first flight")
        check(row["handshake_tls_read_bytes"] > 0, f"{expected_role} handshake read evidence is zero")
        check(row["connect_to_handshake_done_ns"] > 0, f"{expected_role} handshake timing evidence is zero")
        check(row["connect_to_http_200_body_ns"] > 0, f"{expected_role} HTTP timing evidence is zero")
        rows.append(row)
    return rows


def run_pair(client: Path, port: int, ca_der: Path, metrics_enabled: bool) -> list[dict[str, int | str]]:
    command = [str(client), str(port), str(ca_der)]
    if metrics_enabled:
        command.append("--metrics")
    result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, text=True)
    output = result.stdout + result.stderr
    check(result.returncode == 0, f"Armor client failed with {result.returncode}: {output[-2000:]}")
    check(result.stdout == "", "Armor client wrote unexpected stdout")
    check("PASS initial x509 group=x25519mlkem768 alpn=http/1.1 HTTP=200 ticket=memory" in result.stderr,
          "initial verified X.509 hybrid HTTP exchange was not confirmed")
    check("PASS real ticket rejected before connect by require_mldsa and strict issuer policy" in result.stderr,
          "strict proof-policy ticket rejection was not confirmed")
    check("PASS resumed proof=resumed_psk fresh_hybrid=x25519mlkem768 alpn=http/1.1 cert=none peer_signature=none HTTP=200" in result.stderr,
          "hybrid PSK-DHE resumption did not satisfy proof and HTTP assertions")
    check("TICKET=" not in output and "PSK=" not in output, "client emitted ticket or PSK material")
    return validate_metric_rows(result.stderr, metrics_enabled)


def percentile_nearest_rank(values: list[int], percent: int) -> int:
    ordered = sorted(values)
    rank = max(1, (percent * len(ordered) + 99) // 100)
    return ordered[rank - 1]


def median_integer(values: list[int]) -> int:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) // 2


def print_benchmark_summary(
    metrics_by_role: dict[str, list[dict[str, int | str]]],
    sample_count: int,
) -> None:
    metric_units = (
        ("first_flight_bytes", "bytes"),
        ("handshake_tls_written_bytes", "bytes"),
        ("handshake_tls_read_bytes", "bytes"),
        ("post_handshake_read_ahead_bytes", "bytes"),
        ("connect_to_handshake_done_ns", "ns"),
        ("connect_to_http_200_body_ns", "ns"),
    )
    for role in ("full", "resumed"):
        rows = metrics_by_role[role]
        check(len(rows) == sample_count, f"{role} measured sample count does not match --samples")
        for metric, unit in metric_units:
            values = [int(row[metric]) for row in rows]
            summary = {
                "role": role,
                "metric": metric,
                "unit": unit,
                "count": sample_count,
                "median": median_integer(values),
                "p95": percentile_nearest_rank(values, 95),
                "p99": percentile_nearest_rank(values, 99),
                "percentile_method": "nearest-rank",
            }
            print("SUMMARY " + json.dumps(summary, sort_keys=True, separators=(",", ":")))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--samples", type=int, metavar="N", help=f"opt in to loopback metrics; measured pairs 1..{MAX_SAMPLES}")
    parser.add_argument("--warmups", type=int, default=0, metavar="W", help=f"unreported warmup pairs before samples (0..{MAX_WARMUPS}; requires --samples)")
    args = parser.parse_args()

    if args.samples is None:
        if args.warmups != 0:
            parser.error("--warmups requires --samples")
        sample_count = 0
        warmup_count = 0
    else:
        if not 1 <= args.samples <= MAX_SAMPLES:
            parser.error(f"--samples must be in 1..{MAX_SAMPLES}")
        if not 0 <= args.warmups <= MAX_WARMUPS:
            parser.error(f"--warmups must be in 0..{MAX_WARMUPS}")
        if args.samples + args.warmups > MAX_PAIRS:
            parser.error(f"--samples plus --warmups must not exceed {MAX_PAIRS}")
        sample_count = args.samples
        warmup_count = args.warmups
    metrics_enabled = sample_count != 0
    pair_count = sample_count + warmup_count if metrics_enabled else 1

    version = run(args.openssl, "version").strip()
    groups = run(args.openssl, "list", "-tls-groups")
    check(re.search(rf"(?<![A-Za-z0-9]){GROUP}(?![A-Za-z0-9])", groups) is not None,
          "OpenSSL does not provide X25519MLKEM768; this acceptance test fails closed")
    print(version)
    if metrics_enabled:
        zig_version = run(args.zig, "version").strip()
        environment = {
            "openssl": version,
            "zig": zig_version,
            "python": platform.python_version(),
            "os": platform.system(),
            "os_release": platform.release(),
            "machine": platform.machine(),
            "client_mode": "ReleaseSafe",
            "target": "127.0.0.1 loopback",
        }
        print("BENCH_ENV " + json.dumps(environment, sort_keys=True, separators=(",", ":")))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-resume-interop-", dir=cache) as temp:
        work = Path(temp)
        client = build_client(args.zig, work)
        ca_der, leaf_pem, leaf_key = make_pki(args.openssl, work)
        port = free_port()
        log_path = work / "s_server.log"
        accepted_sessions = 2 * pair_count
        with log_path.open("wb") as log:
            server = subprocess.Popen(
                [args.openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-www", "-tls1_3",
                 "-num_tickets", "1", "-groups", GROUP, "-alpn", "http/1.1", "-naccept", str(accepted_sessions),
                 "-cert", str(leaf_pem), "-key", str(leaf_key)],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        try:
            wait_ready(server, log_path)
            measured: dict[str, list[dict[str, int | str]]] = {"full": [], "resumed": []}
            for pair_index in range(pair_count):
                pair_metrics = run_pair(client, port, ca_der, metrics_enabled)
                if not metrics_enabled:
                    continue
                phase = "warmup" if pair_index < warmup_count else "sample"
                sample_index = pair_index + 1 if phase == "warmup" else pair_index - warmup_count + 1
                for row in pair_metrics:
                    metric_row = {"phase": phase, "pair": pair_index + 1, "sample": sample_index, **row}
                    print("METRIC " + json.dumps(metric_row, sort_keys=True, separators=(",", ":")))
                    if phase == "sample":
                        measured[str(row["role"])].append(row)
            if metrics_enabled:
                print_benchmark_summary(measured, sample_count)
            check(stop_server(server, accepted_sessions) == 0,
                  f"OpenSSL s_server failed after {accepted_sessions} accepted sessions")
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=2)

    print("PASS Armor verified X.509 hybrid handshake, strict ticket-policy rejection, and resumed hybrid HTTP")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor outbound ticket acceptance: {exc}")
