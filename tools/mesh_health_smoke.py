#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Post-deploy mesh health smoke for dual-node Onyx Server.

Polls Prometheus metrics on one or more nodes and fails if Mooring-established
S2S links or mesh_peers_up look unhealthy.

Usage:
  python3 tools/mesh_health_smoke.py \\
      http://127.0.0.1:9130/metrics \\
      http://ircx.us:9130/metrics

Dual-node via SSH (metrics often bound to localhost only):
  MESH_SSH_PEER=trev@ircx.us python3 tools/mesh_health_smoke.py \\
      http://127.0.0.1:9130/metrics

  # Optional: MESH_SSH_METRICS_URL path on remote (default http://127.0.0.1:9130/metrics)
  # Optional: MESH_SSH_BIN (default ssh), MESH_SSH_OPTS (extra ssh args, space-split)

Newer servers also report effective cloak policy and registration-scoped error
totals. Error totals are process-local events, not rates, unique disconnects,
or proof that a pre-registration connection was a scanner. Older servers remain
supported without these optional metrics.

Exit 0 = healthy; 1 = unhealthy or fetch failure; 2 = usage error.
"""
from __future__ import annotations

import math
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

GAUGES = (
    "onyx_s2s_links_active",
    "onyx_s2s_tcp_active",
    "onyx_mesh_peers_up",
    "onyx_mesh_peers_total",
    "onyx_mesh_partitioned",
    "onyx_mesh_quorum",
)
POLICY_GAUGES = (
    "onyx_cloak_anon_rotation_interval_seconds",
    "onyx_cloak_account_enabled",
)
DIAGNOSTIC_EVENTS = ("tls_error", "recv_error", "send_error")
DIAGNOSTIC_METRIC = "onyx_connection_diagnostics_by_registration_total"

DEFAULT_REMOTE_METRICS = "http://127.0.0.1:9130/metrics"
MAX_HTTP_RESPONSE_BYTES = 1024 * 1024  # 1 MiB


def fetch_http(url: str, timeout: float = 5.0, max_bytes: int = MAX_HTTP_RESPONSE_BYTES) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"unsupported metrics URL (expected http/https): {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "onyx-mesh-health-smoke/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"metrics response exceeds {max_bytes} bytes")
        return data.decode("utf-8", "replace")


def fetch_ssh(peer: str, metrics_url: str, timeout: float = 15.0) -> str:
    """Run curl on remote host; metrics ports are often loopback-only."""
    ssh_bin = os.environ.get("MESH_SSH_BIN", "ssh")
    extra = shlex.split(os.environ.get("MESH_SSH_OPTS", ""))
    # -o BatchMode: fail fast without password prompt; ConnectTimeout for hung peers.
    remote_cmd = f"curl -fsS --max-time 5 {shlex.quote(metrics_url)}"
    cmd = [
        ssh_bin,
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        *extra,
        "--",
        peer,
        remote_cmd,
    ]
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as e:
        raise OSError(f"ssh binary not found ({ssh_bin}): {e}") from e
    except subprocess.TimeoutExpired as e:
        raise OSError(f"ssh to {peer} timed out after {timeout}s") from e
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit {proc.returncode}"
        raise OSError(f"ssh {peer} curl failed: {err}")
    return proc.stdout


def parse_gauges(text: str) -> dict[str, float]:
    out: dict[str, float] = {}
    lines = text.splitlines()
    for name in (*GAUGES, *POLICY_GAUGES):
        # An advertised malformed sample is not an older binary lacking the
        # metric. Count every matching row before validating scalar syntax.
        prefix = re.compile(rf"^[ \t]*{re.escape(name)}(?=[ \t{{]|$)")
        rows = [line for line in lines if prefix.match(line)]
        if rows:
            match = re.fullmatch(rf"[ \t]*{re.escape(name)}[ \t]+([^\s]+)[ \t]*", rows[0])
            try:
                out[name] = float(match[1]) if len(rows) == 1 and match else math.nan
            except ValueError:
                out[name] = math.nan
    return out


def check_gauges(label: str, g: dict[str, float]) -> tuple[bool, str]:
    if any(not math.isfinite(value) or value < 0 for value in g.values()):
        return False, f"{label}: invalid nonnegative finite metric value"
    if "onyx_s2s_links_active" not in g and "onyx_s2s_tcp_active" not in g:
        # Older binary without Mooring-established gauge semantics still has peers_up.
        if g.get("onyx_mesh_peers_up", 0) >= 1 and g.get("onyx_mesh_partitioned", 1) == 0:
            return True, f"{label}: peers_up={g.get('onyx_mesh_peers_up')} (legacy metrics OK)"
        return False, f"{label}: missing s2s_links_active and peers not up ({g})"

    links = g.get("onyx_s2s_links_active", 0)
    peers = g.get("onyx_mesh_peers_up", 0)
    part = g.get("onyx_mesh_partitioned", 1)
    tcp = g.get("onyx_s2s_tcp_active")  # None on older binaries
    bits = f"links_active={links} peers_up={peers} partitioned={part}"
    if tcp is not None:
        bits += f" tcp_active={tcp}"
    if part != 0:
        return False, f"{label}: partitioned — {bits}"
    if peers < 1:
        reason = "secured link without live mesh membership" if links >= 1 else "no established mesh peer"
        return False, f"{label}: {reason} — {bits}"
    if tcp is not None and links < 1:
        return False, f"{label}: peers_up without Mooring links_active — {bits}"
    if tcp is not None and tcp < 1:
        return False, f"{label}: secured link without a TCP slot — {bits}"
    # Older binaries only had links_active tied to TCP accept; peers_up is the
    # health truth there when links_active is present but tcp_active is absent.
    return True, f"{label}: OK — {bits}"


def policy_summary(g: dict[str, float]) -> str:
    """Only effective runtime policy is displayed; startup files are not read."""
    present = [name in g for name in POLICY_GAUGES]
    if not any(present):
        return ""
    if not all(present):
        raise ValueError("incomplete effective cloak policy metrics")
    interval, account = (g[name] for name in POLICY_GAUGES)
    if not interval.is_integer() or not 0 <= interval <= 31_536_000 or account not in (0, 1):
        raise ValueError("invalid effective cloak policy metrics")
    seconds = int(interval)
    cadence = "disabled" if seconds == 0 else f"{seconds // 86400}d" if seconds % 86400 == 0 else f"{seconds}s"
    return f" anon_cloak_rotation={cadence} account_cloak={'on' if account else 'off'}"


def diagnostic_summary(body: str) -> str:
    """Process-local event totals, not rates or a count of disconnected people."""
    samples: dict[tuple[str, str], int] = {}
    found = False
    for source_line in body.splitlines():
        line = source_line.lstrip(" \t")
        if not re.match(re.escape(DIAGNOSTIC_METRIC) + r"(?=[ \t{]|$)", line):
            continue
        found = True
        match = re.fullmatch(re.escape(DIAGNOSTIC_METRIC) + r'\{([^}]*)\}[ \t]+([0-9]+)[ \t]*', line)
        if not match:
            raise ValueError("invalid registration diagnostic metrics")
        if not re.fullmatch(r'\w+="[A-Za-z0-9_]+"(?:,[ \t]*\w+="[A-Za-z0-9_]+")*', match[1]):
            raise ValueError("invalid registration diagnostic labels")
        pairs = re.findall(r'(\w+)="([A-Za-z0-9_]+)"', match[1])
        labels = dict(pairs)
        if len(pairs) != 2 or set(labels) != {"event", "registered"} or labels["registered"] not in ("true", "false"):
            raise ValueError("invalid registration diagnostic labels")
        # Ignore future event kinds without printing their labels or raw data.
        if labels["event"] not in DIAGNOSTIC_EVENTS:
            continue
        key = (labels["event"], labels["registered"])
        count = int(match[2])
        if key in samples or count > 2**64 - 1:
            raise ValueError("duplicate or overflowing registration diagnostic metrics")
        samples[key] = count
    if not found:
        return ""
    if any((event, registered) not in samples for event in DIAGNOSTIC_EVENTS for registered in ("false", "true")):
        raise ValueError("incomplete registration diagnostic metrics")
    return (
        f" registered_tls_errors_total={samples['tls_error', 'true']}"
        f" pre_registration_tls_errors_total={samples['tls_error', 'false']}"
        f" registered_recv_errors_total={samples['recv_error', 'true']}"
        f" registered_send_errors_total={samples['send_error', 'true']}"
    )


def check_metrics(label: str, body: str) -> tuple[bool, str]:
    g = parse_gauges(body)
    ok, message = check_gauges(label, g)
    try:
        return ok, message + policy_summary(g) + diagnostic_summary(body)
    except ValueError as error:
        return False, f"{message}; {error}"


def check_node(url: str) -> tuple[bool, str]:
    try:
        body = fetch_http(url)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
        return False, f"{url}: fetch failed: {e}"
    return check_metrics(url, body)


def check_ssh_peer(peer: str) -> tuple[bool, str]:
    metrics_url = os.environ.get("MESH_SSH_METRICS_URL", DEFAULT_REMOTE_METRICS)
    label = f"ssh:{peer}:{metrics_url}"
    try:
        body = fetch_ssh(peer, metrics_url)
    except OSError as e:
        return False, f"{label}: fetch failed: {e}"
    return check_metrics(label, body)


def main(argv: list[str]) -> int:
    usage = (
        "usage: mesh_health_smoke.py <metrics-url> [metrics-url...]\n"
        "   or: MESH_SSH_PEER=user@host mesh_health_smoke.py [local-metrics-url...]"
    )
    if any(arg in ("-h", "--help") for arg in argv[1:]):
        print(usage)
        print("\nChecks established mesh links, membership and partition state.")
        print("Newer servers also report active cloak policy and registration-scoped error event totals.")
        print("Totals are cumulative for the current diagnostic runtime, not rates or unique disconnects.")
        print("MESH_SSH_METRICS_URL overrides the peer URL; MESH_SSH_BIN and MESH_SSH_OPTS select SSH.")
        return 0
    if any(arg.startswith("-") for arg in argv[1:]):
        print("unknown option; use --help", file=sys.stderr)
        return 2
    ssh_peer = os.environ.get("MESH_SSH_PEER", "").strip()
    urls = argv[1:]
    if not urls and not ssh_peer:
        print(
            usage,
            file=sys.stderr,
        )
        return 2
    ok_all = True
    for url in urls:
        ok, msg = check_node(url)
        print(msg)
        ok_all = ok_all and ok
    if ssh_peer:
        ok, msg = check_ssh_peer(ssh_peer)
        print(msg)
        ok_all = ok_all and ok
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
