#!/usr/bin/env python3
"""Run the fixed local Armor peer acceptance matrix and emit one JSON receipt.

This wrapper only starts the repository's fixed loopback drivers. It accepts
resolved executable inputs, never a command manifest. Child output stays
private to this process; the final receipt contains normalized versions,
SHA-256 input identities, fixed row IDs, expected checks, and outcome codes.
No prebuilt binary provenance is inferred from a version string or digest.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT_SECONDS = 600.0
VERSION_TIMEOUT_SECONDS = 10.0
TOTAL_TIMEOUT_SECONDS = 2400.0
TERM_GRACE_SECONDS = 1.5

PEER_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768")
LOSS_ROWS = frozenset({
    "openssl/direct",
    "openssl/retry",
    "curl/direct",
    "curl/retry",
})
TOOL_INPUTS = (
    "tools/armor_peer_suite.py",
    "tools/test_armor_peer_suite.py",
    "tools/armor_pq_interop.py",
    "tools/armor_resume_interop.py",
    "tools/armor_resume_client.zig",
    "tools/armor_ech_interop.py",
    "tools/armor_ech_dot_interop.py",
    "tools/armor_ech_dot_ct_interop.py",
    "tools/armor_ech_provision_interop.py",
    "tools/armor_mldsa_client_interop.py",
    "tools/armor_mldsa_sign_interop.py",
    "tools/armor_mldsa_server_interop.py",
    "tools/armor_go_pq_interop.py",
    "tools/armor_go_pq_peer.go",
    "tools/armor_pq_authority.py",
    "tools/armor_mldsa_crl_interop.py",
    "tools/armor_pq_compression_interop.py",
    "tools/armor_flight_measure.py",
    "tools/armor_quic_pq_interop.py",
    "tools/armor_quic_pq_peers.py",
    "tools/armor_quic_pq.zig",
    "tools/armor_quic_pq_server.zig",
    "tools/armor_quic_chain.zig",
    "tools/armor_ticket_rotation.zig",
    "tools/armor_tls_status_interop.py",
    "tools/armor_tls_status_client.zig",
    "tools/armor_quic_status_interop.py",
    "tools/armor_ct_v2_interop.py",
    "tools/armor_ct_v2_carriers.py",
    "tools/armor_ct_v2_tls.py",
    "tools/armor_ct_list_fetch.zig",
    "tools/armor_ct_log_list.py",
    "tools/armor_ct_list_rotation.py",
)
CT_CASES = (
    "PASS certificate-entry quorum=1 outcome=accepted",
    "PASS no-evidence quorum=1 outcome=InsufficientScts",
    "PASS one-log quorum=2 outcome=InsufficientScts",
    "PASS embedded quorum=1 outcome=accepted",
    "PASS empty-tls-extension quorum=1 outcome=accepted",
    "PASS stapled quorum=1 outcome=accepted",
    "PASS three-logs quorum=3 outcome=accepted",
    "PASS duplicate-log quorum=3 outcome=InsufficientScts",
    "PASS changed-tbs quorum=2 outcome=BadSct",
    "PASS ocsp-changed-tbs quorum=2 outcome=BadSct",
    "PASS missing-staple-log quorum=3 outcome=InsufficientScts",
)
CT_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
DOT_CASES = (
    "PASS authenticated DoT AliasMode, fragmented frames, A/AAAA order and direct ECH",
    "PASS authenticated stale ECH publication, one retry on the same selected endpoint",
    "PASS replacement publication and changed ServiceMode endpoint port",
    "PASS optional authenticated DoT HTTPS/SVCB profile with h2",
    "PASS authenticated SVCB/address TTL expiry during a delayed origin handshake",
    "PASS fail-closed DoT authentication, AD, owner, alias, TTL, SVCB and address refusals",
)

DOT_CT_CASES = (
    "PASS signed localhost CT list, two SCTs, trusted DoT and direct ECH",
    "PASS two signed SCTs delivered on both ECH attempts",
    "PASS second ECH attempt with one SCT is refused by the two-log quorum",
    "PASS matched second ECH attempt with two SCTs is accepted",
    "PASS expired, wrong-audience, rollback and withdrawal CT inputs fail before DoT",
    "PASS missing CertificateEntry SCT is refused without a client Finished",
    "PASS long-lived signed CT policy accepts the same 6.5s delayed handshake",
    "PASS signed CT expiry during delayed ECH handshake is verification/trust",
)


class SuiteFailure(Exception):
    """Failure carrying a stable, sanitized receipt code only."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ProcessResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    launch_failed: bool = False
    pid: int | None = None


@dataclass(frozen=True)
class RowSpec:
    row_id: str
    command: tuple[str, ...]
    expected: dict[str, Any]
    validator: str
    timeout_seconds: float = TIMEOUT_SECONDS


def build_parser() -> argparse.ArgumentParser:
    class ReceiptParser(argparse.ArgumentParser):
        def error(self, _message: str) -> None:
            receipt = {"schema_version": 1, "suite": "armor-peer-suite", "status": "failed",
                       "error_code": "invalid_arguments", "rows": []}
            print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
            raise SystemExit(2)

    parser = ReceiptParser(description=__doc__)
    parser.add_argument("--armor", required=True, type=Path, help="built Armor CLI executable")
    parser.add_argument("--zig", required=True, type=Path, help="Zig 0.17 compiler executable")
    parser.add_argument("--openssl", required=True, type=Path, help="OpenSSL 3.5 executable")
    parser.add_argument("--openssl4", required=True, type=Path, help="OpenSSL 4.1 executable")
    parser.add_argument("--curl", required=True, type=Path, help="curl with HTTP/3 executable")
    return parser


def minimal_environment(private_home: Path, private_tmp: Path, private_cache: Path) -> dict[str, str]:
    """Build a sterile environment with no inherited proxy or credential vars."""
    env = {
        "PATH": os.defpath,
        "HOME": str(private_home),
        "TMPDIR": str(private_tmp),
        "TMP": str(private_tmp),
        "TEMP": str(private_tmp),
        "XDG_CACHE_HOME": str(private_cache),
        "OPENSSL_CONF": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONHASHSEED": "0",
        "LC_ALL": "C",
        "LANG": "C",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a child and every driver-spawned descendant in its session."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + TERM_GRACE_SECONDS
        while time.monotonic() < deadline:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    elif proc.poll() is None:
        proc.terminate()
    try:
        proc.communicate(timeout=TERM_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()


def run_process(
    argv: tuple[str, ...] | list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
) -> ProcessResult:
    """Run one fixed argv without a shell and clean its process group on timeout."""
    try:
        proc = subprocess.Popen(
            [str(arg) for arg in argv],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
            close_fds=True,
        )
    except OSError:
        return ProcessResult(None, b"", b"", launch_failed=True)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        kill_process_group(proc)
        return ProcessResult(proc.returncode, b"", b"", timed_out=True, pid=proc.pid)
    except BaseException:
        kill_process_group(proc)
        raise
    kill_process_group(proc)
    return ProcessResult(proc.returncode, stdout, stderr, pid=proc.pid)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def public_input_paths(root: Path) -> list[str]:
    """Return the fixed driver allowlist and tracked source tree, rejecting links."""
    try:
        result = subprocess.run(
            ("git", "ls-files", "-z", "--", "src"),
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.defpath, "LC_ALL": "C", "LANG": "C", "GIT_OPTIONAL_LOCKS": "0"},
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SuiteFailure("source_inventory_failed") from exc
    if result.returncode != 0:
        raise SuiteFailure("source_inventory_failed")
    names = {name.decode("utf-8", "strict") for name in result.stdout.split(b"\0") if name}
    names = {name for name in names if name.startswith("src/")}
    if not names:
        raise SuiteFailure("source_tree_empty")
    required = {"src/crypto/ct_list_jws.zig", "src/crypto/ct_log_list.zig", "src/crypto/ct_log_store.zig",
                "src/cli/ct_list_cmd.zig", "src/root.zig", "src/crypto/sct_v2.zig", "src/proto/ct_v2.zig",
                "src/daemon/http_fetch/contracts.zig", "src/daemon/http_fetch/tls_exchange.zig",
                "src/cli/ech_connect.zig", "src/cli/ech_dot.zig", "src/proto/dns/ech_answer.zig",
                "src/crypto/tls_ech_resolver.zig", "src/crypto/tls_ech_resolver_tests.zig"}
    if not required.issubset(names):
        raise SuiteFailure("source_input_missing")
    names.update(TOOL_INPUTS)
    ordered = sorted(names)
    for relative in ordered:
        path = root / relative
        if not path.is_file():
            raise SuiteFailure("source_input_missing")
        if path.is_symlink():
            raise SuiteFailure("source_input_symlink")
    return ordered


def snapshot_paths(root: Path, relative_paths: list[str] | tuple[str, ...]) -> dict[str, Any]:
    """Hash an explicit allowlist without recording the paths in the receipt."""
    digest = hashlib.sha256()
    ordered = sorted(relative_paths)
    if not ordered:
        raise SuiteFailure("source_tree_empty")
    for name in ordered:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise SuiteFailure("source_input_changed")
        relative = name.encode("utf-8")
        content_hash = bytes.fromhex(sha256_file(path))
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(content_hash)
    return {"count": len(ordered), "sha256": digest.hexdigest()}


def source_snapshot(root: Path) -> tuple[list[str], dict[str, Any]]:
    paths = public_input_paths(root)
    return paths, snapshot_paths(root, paths)


def copy_public_inputs(source_root: Path, destination_root: Path, relative_paths: list[str]) -> None:
    for relative in relative_paths:
        source = source_root / relative
        if source.is_symlink() or not source.is_file():
            raise SuiteFailure("source_input_changed")
        destination = destination_root / relative
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(source, destination, follow_symlinks=False)


def resolve_executable(path: Path) -> Path:
    candidate = path
    if not candidate.is_absolute():
        found = shutil.which(str(candidate))
        if found is not None:
            candidate = Path(found)
        else:
            candidate = ROOT / candidate
    try:
        resolved = candidate.resolve(strict=True)
        mode = resolved.stat().st_mode
    except OSError as exc:
        raise SuiteFailure("executable_unavailable") from exc
    if not stat.S_ISREG(mode) or not os.access(resolved, os.X_OK):
        raise SuiteFailure("executable_unavailable")
    return resolved


def normalize_version(role: str, result: ProcessResult) -> str:
    """Validate a version command and return a path-free normalized identity."""
    if result.launch_failed:
        raise SuiteFailure("version_launch_failed")
    if result.timed_out:
        raise SuiteFailure("version_timeout")
    if result.returncode is None:
        raise SuiteFailure("version_launch_failed")
    text = (result.stdout + b"\n" + result.stderr).decode("utf-8", "replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if role == "armor":
        if result.returncode != 0 or not lines or not lines[0].startswith("armor — pure-Zig crypto toolkit"):
            raise SuiteFailure("armor_identity_mismatch")
        return "unreported-version (Armor CLI banner verified)"
    if result.returncode != 0 or not lines:
        raise SuiteFailure("version_mismatch")
    first = lines[0]
    if role == "zig":
        if not re.fullmatch(r"0\.17\.0(?:[-+][0-9A-Za-z.-]+)?", first):
            raise SuiteFailure("zig_version_mismatch")
        return first
    if role in ("openssl35", "openssl4"):
        match = re.match(r"^OpenSSL (\d+\.\d+\.\d+)(?:\s|$)", first)
        if match is None:
            raise SuiteFailure("openssl_version_mismatch")
        version = match.group(1)
        if role == "openssl35" and not version.startswith("3.5."):
            raise SuiteFailure("openssl35_version_mismatch")
        if role == "openssl4" and version != "4.1.1":
            raise SuiteFailure("openssl4_version_mismatch")
        return f"OpenSSL {version}"
    if role == "curl":
        match = re.match(r"^curl (\d+\.\d+\.\d+)\b", first)
        feature_lines = [line for line in lines if line.startswith("Features:")]
        if match is None or len(feature_lines) != 1 or not re.search(r"\bHTTP3\b", feature_lines[0]):
            raise SuiteFailure("curl_http3_version_mismatch")
        backend = re.search(r"\bOpenSSL/(\d+\.\d+\.\d+)\b", first)
        suffix = f"; OpenSSL {backend.group(1)}" if backend else ""
        return f"curl {match.group(1)}; HTTP/3{suffix}"
    if role == "python":
        return sys.version.split()[0]
    raise SuiteFailure("unknown_version_role")


def classify_process(result: ProcessResult) -> tuple[str, int | None]:
    """Return a receipt-safe outcome with no child output or argv."""
    if result.timed_out:
        return "timeout", None
    if result.launch_failed:
        return "launch_failed", None
    if result.returncode != 0:
        return "exit_nonzero", result.returncode
    return "completed", 0


def expected_rows() -> list[dict[str, Any]]:
    return [
        {"id": "tls.pq.openssl35", "expected": {"client_sessions": 12, "server_sessions": 10,
            "cipher_policy": 1, "json_reporting": 1, "strict_client_rejects": 2,
            "disjoint_policy_rejects": 2, "dev_full_preflight": True}},
        {"id": "tls.resume.openssl35", "expected": {"verified_full_http": True,
            "strict_ticket_policy_rejection": True, "hybrid_resumed_http": True}},
        {"id": "tls.ticket_rotation.release_safe", "expected": {"tests_passed": 1}},
        {"id": "tls.ech.openssl4.x25519mlkem768", "expected": {"pass_lines": 19,
            "rotation_summary": True, "fresh_retry_only": True}},
        {"id": "tls.ech.openssl4.secp256r1mlkem768", "expected": {"pass_lines": 19,
            "rotation_summary": True, "fresh_retry_only": True}},
        {"id": "quic.pq.native.release_safe", "expected": {"tests_passed": 2,
            "terminal_summary": True, "preset_exchanges": 2, "custom_exchanges": 2}},
        {"id": "quic.pq.peers.release_safe", "expected": {"strict_cases": 8,
            "loss_cases": 4, "peers": 2, "transports": 2}},
        {"id": "tls.pq_compression.openssl4", "expected": {"mldsa_sessions": 36,
            "ed25519_sessions": 12, "disabled_fallback_sessions": 1, "expected_rejects": 5,
            "selected_path_sessions": 8, "anchor_orders": 2}},
        {"id": "tls.ct_v2.openssl35", "expected": {"cases": 11, "accepted": 5,
            "refused": 6, "mode": "direct"}},
        {"id": "tls.ct_v2.openssl4.http_fetch", "expected": {"cases": 11, "accepted": 5,
            "refused": 6, "mode": "http_fetch"}},
        {"id": "tls.ct_list.openssl4.rotation", "expected": {"decisions": 27, "accepted": 3,
            "refused": 6, "authorities": 3}},
        {"id": "tls.ech.dot.openssl4", "expected": {"pass_lines": 6,
            "confirmed_successes": 5, "confirmed_refusal_summaries": 1}},
        {"id": "tls.ech.dot.ct.openssl4", "expected": {"cases": 8, "required_logs": 2,
            "retry_quorum_checked": True, "delayed_expiry_checked": True}},
    ]


def driver_specs(
    *,
    python_executable: Path,
    armor: Path,
    zig: Path,
    openssl35: Path,
    openssl4: Path,
    curl: Path,
    driver_root: Path,
) -> list[RowSpec]:
    py = str(python_executable)
    tools = driver_root / "tools"
    specs = [
        RowSpec(
            "tls.pq.openssl35",
            (py, "-B", str(tools / "armor_pq_interop.py"), str(armor), "--openssl", str(openssl35)),
            expected_rows()[0]["expected"], "pq", 900,
        ),
        RowSpec(
            "tls.resume.openssl35",
            (py, "-B", str(tools / "armor_resume_interop.py"), "--zig", str(zig), "--openssl", str(openssl35)),
            expected_rows()[1]["expected"], "resume", 600,
        ),
        RowSpec(
            "tls.ticket_rotation.release_safe",
            (str(zig), "test", "-OReleaseSafe", "--dep", "onyx_server",
             "-Mroot=tools/armor_ticket_rotation.zig", "-Monyx_server=src/root.zig"),
            expected_rows()[2]["expected"], "ticket", 600,
        ),
    ]
    for index, group in enumerate(PEER_GROUPS, start=3):
        specs.append(RowSpec(
            expected_rows()[index]["id"],
            (py, "-B", str(tools / "armor_ech_interop.py"), str(armor), "--openssl", str(openssl4),
             "--group", group),
            expected_rows()[index]["expected"], "ech", 600,
        ))
    specs.extend([
        RowSpec(
            "quic.pq.native.release_safe",
            (py, "-B", str(tools / "armor_quic_pq_interop.py"), "--zig", str(zig),
             "--openssl", str(openssl35), "--optimize", "ReleaseSafe"),
            expected_rows()[5]["expected"], "quic", 900,
        ),
        RowSpec(
            "quic.pq.peers.release_safe",
            (py, "-B", str(tools / "armor_quic_pq_peers.py"), "--zig", str(zig),
             "--openssl", str(openssl35), "--curl", str(curl), "--optimize", "ReleaseSafe"),
            expected_rows()[6]["expected"], "peers", 900,
        ),
        RowSpec(
            "tls.pq_compression.openssl4",
            (py, "-B", str(tools / "armor_pq_compression_interop.py"), str(armor), "--openssl", str(openssl4)),
            expected_rows()[7]["expected"], "compression", 900,
        ),
        RowSpec(
            "tls.ct_v2.openssl35",
            (py, "-B", str(tools / "armor_ct_v2_tls.py"), "--optimize", "ReleaseSafe",
             "--openssl", str(openssl35), "--zig", str(zig)),
            expected_rows()[8]["expected"], "ct_direct", 900,
        ),
        RowSpec(
            "tls.ct_v2.openssl4.http_fetch",
            (py, "-B", str(tools / "armor_ct_v2_tls.py"), "--optimize", "ReleaseSafe",
             "--openssl", str(openssl4), "--zig", str(zig), "--http-fetch"),
            expected_rows()[9]["expected"], "ct_http_fetch", 900,
        ),
        RowSpec(
            "tls.ct_list.openssl4.rotation",
            (py, "-B", str(tools / "armor_ct_list_rotation.py"), "--armor", str(armor),
             "--openssl", str(openssl4), "--zig", str(zig)),
            expected_rows()[10]["expected"], "ct_rotation", 900,
        ),
        RowSpec(
            "tls.ech.dot.openssl4",
            (py, "-B", str(tools / "armor_ech_dot_interop.py"), "--armor", str(armor),
             "--openssl", str(openssl4)),
            expected_rows()[11]["expected"], "ech_dot", 900,
        ),
        RowSpec(
            "tls.ech.dot.ct.openssl4",
            (py, "-B", str(tools / "armor_ech_dot_ct_interop.py"), "--armor", str(armor),
             "--openssl", str(openssl4)),
            expected_rows()[12]["expected"], "ech_dot_ct", 900,
        ),
    ])
    return specs


def nonempty_lines(output: bytes) -> list[str]:
    return [line.strip() for line in output.decode("utf-8", "replace").splitlines() if line.strip()]


def validate_openssl_banner(lines: list[str], version: str) -> None:
    prefix = version + " "
    if not lines or not lines[0].startswith(prefix):
        raise SuiteFailure("summary_mismatch")


def validate_pq(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    validate_openssl_banner(lines, version)
    passes = [line for line in lines if line.startswith("PASS ")]
    client_count = sum(line.startswith("PASS Armor client, verify and certificate inspection,") for line in passes)
    server_count = sum(line.startswith("PASS Armor hybrid server echo,") for line in passes)
    cipher_count = passes.count("PASS Armor cipher policy JSON")
    session_count = passes.count("PASS Armor JSON reports ECH and delegated credentials independently and rejects disjoint ALPN")
    strict_count = passes.count("PASS strict client rejects classical proof")
    disjoint_count = passes.count("PASS disjoint groups, wrong CA, wrong hostname and default-off verification")
    expected_known = client_count + server_count + cipher_count + session_count + strict_count + disjoint_count
    if (client_count, server_count, cipher_count, session_count, strict_count, disjoint_count, len(passes)) != (
        12, 10, 1, 1, 2, 2, 28,
    ) or expected_known != len(passes):
        raise SuiteFailure("summary_mismatch")
    return {"client_sessions": client_count, "server_sessions": server_count,
            "cipher_policy": cipher_count, "json_reporting": session_count,
            "strict_client_rejects": strict_count, "disjoint_policy_rejects": disjoint_count,
            "dev_full_preflight": True}


def validate_resume(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    validate_openssl_banner(lines, version)
    summary = "PASS Armor verified X.509 hybrid handshake, strict ticket-policy rejection, and resumed hybrid HTTP"
    if lines.count(summary) != 1 or len(lines) != 2:
        raise SuiteFailure("summary_mismatch")
    return {"verified_full_http": True, "strict_ticket_policy_rejection": True, "hybrid_resumed_http": True}


def validate_ticket(output: bytes) -> dict[str, Any]:
    lines = nonempty_lines(output)
    summary_count = sum(re.fullmatch(r"All 1 tests? passed\.?", line) is not None for line in lines)
    if summary_count != 1:
        raise SuiteFailure("summary_mismatch")
    return {"tests_passed": 1}


def validate_ech(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    validate_openssl_banner(lines, version)
    pass_lines = [line for line in lines if line.startswith("PASS ")]
    rotations = [line for line in lines if line.startswith("ECH rotation counts:")]
    marker_counts = {
        "armor_client": sum(line.startswith("PASS Armor client ECH ") for line in pass_lines),
        "openssl_client": sum(line.startswith("PASS OpenSSL client ECH,") for line in pass_lines),
        "stale_config": sum(line == "PASS stale ECH config rejected with handshake/ech and TLS alert 121" for line in pass_lines),
        "overlap": sum(line.startswith("PASS OpenSSL ECH overlap accepts ") for line in pass_lines),
        "unknown_overlap": sum(line == "PASS unknown overlap config receives exactly the new retry list" for line in pass_lines),
        "valid_cover": sum(line == "PASS valid-cover control with PRIVATE_NAME: stale retry and explicit replacement accepted" for line in pass_lines),
        "wrong_cover": sum(line == "PASS wrong-cover stale config: identity failure with retry extension sent, no session or reconnect" for line in pass_lines),
        "no_retry": sum(line == "PASS old config against new-only private default: ECH refused without retry material or verified session" for line in pass_lines),
    }
    if (marker_counts != {"armor_client": 8, "openssl_client": 2, "stale_config": 1, "overlap": 4,
                          "unknown_overlap": 1, "valid_cover": 1, "wrong_cover": 1, "no_retry": 1} or
        len(pass_lines) != 19 or len(set(pass_lines)) != 19 or len(rotations) != 1):
        raise SuiteFailure("summary_mismatch")
    match = re.fullmatch(
        r"ECH rotation counts: accepted HRR handshakes=(\d+); new-connection retry responses=(\d+); "
        r"explicit fresh retry-config connections=(\d+)", rotations[0],
    )
    if match is None or tuple(map(int, match.groups())) != (2, 5, 1):
        raise SuiteFailure("summary_mismatch")
    return {"pass_lines": 19, "rotation_summary": True, "fresh_retry_only": True,
            "marker_counts": marker_counts, "rotation_counts": [int(value) for value in match.groups()]}


def validate_ech_dot(output: bytes, version: str) -> dict[str, Any]:
    """Require the six fixed ECH-over-DoT result lines in driver order.

    The current driver captures its OpenSSL version check and prints no version
    banner. Its public output is exactly the six PASS summaries below.
    """
    if version != "OpenSSL 4.1.1" or output != ("\n".join(DOT_CASES) + "\n").encode("ascii"):
        raise SuiteFailure("summary_mismatch")
    return {"pass_lines": 6, "confirmed_successes": 5, "confirmed_refusal_summaries": 1}


def validate_ech_dot_ct(output: bytes, version: str) -> dict[str, Any]:
    summary = (rf"PASS {re.escape(version)} (?:0?[1-9]|[12][0-9]|3[01]) (?:{CT_MONTHS}) [0-9]{{4}} "
               r"signed CT over authenticated DoT/ECH")
    lines = output.decode("ascii", "replace").splitlines()
    if tuple(lines[:-1]) != DOT_CT_CASES or not re.fullmatch(summary, lines[-1]):
        raise SuiteFailure("summary_mismatch")
    return {"cases": 8, "required_logs": 2, "retry_quorum_checked": True, "delayed_expiry_checked": True}


def validate_quic(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    test_summaries = [line for line in lines if re.fullmatch(r"All 2 tests? passed\.?", line)]
    terminal = [line for line in lines if re.fullmatch(
        rf"PASS {re.escape(version)} .*: ReleaseSafe native fixture; "
        r"ML-DSA-65 root, ML-DSA-44 intermediate, deterministic Ed25519 leaf", line,
    )]
    # The Zig runner can put the first receipt on the same line as a test name.
    receipts = []
    for line in lines:
        if "verified QUIC certificates=" not in line:
            continue
        receipt = re.search(
            r"verified QUIC certificates=(\d+) DER=[1-9]\d* bytes, "
            r"before validation tx=([1-9]\d*) rx=([1-9]\d*), dropped=([1-9]\d*) bytes, "
            r"request and response FIN policy=(\w+)$", line,
        )
        if receipt is None or line.count("verified QUIC certificates=") != 1:
            raise SuiteFailure("summary_mismatch")
        certificates, tx, rx, dropped, policy = receipt.groups()
        if not int(dropped) <= int(tx) <= 3 * int(rx):
            raise SuiteFailure("summary_mismatch")
        receipts.append((certificates, policy))
    if len(test_summaries) != 1 or len(terminal) != 1 or sorted(receipts) != [
        ("2", "custom"), ("2", "mldsa_only"), ("9", "custom"), ("9", "ed25519_only"),
    ]:
        raise SuiteFailure("summary_mismatch")
    return {"tests_passed": 2, "terminal_summary": True, "preset_exchanges": 2, "custom_exchanges": 2}


def validate_peers(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    loss_lines = [line for line in lines if line.startswith("PASS loss ")]
    loss_ids: set[str] = set()
    for line in loss_lines:
        match = re.match(r"^PASS loss (openssl|curl)/(direct|retry): ", line)
        if match is None:
            raise SuiteFailure("summary_mismatch")
        loss_ids.add(f"{match.group(1)}/{match.group(2)}")
    terminal = [line for line in lines if line.startswith("PASS Armor QUIC PQ peers:")]
    if len(loss_lines) != 4 or loss_ids != LOSS_ROWS or len(terminal) != 1:
        raise SuiteFailure("summary_mismatch")
    expected = (f"PASS Armor QUIC PQ peers: 8 strict verification cases (OpenSSL {version.split()[-1]}, "
                "4 baseline + 4 loss; OpenSSL and curl; direct and Retry)")
    if terminal[0] != expected:
        raise SuiteFailure("summary_mismatch")
    return {"strict_cases": 8, "loss_cases": len(loss_ids), "peers": 2, "transports": 2}


def validate_compression(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    validate_openssl_banner(lines, version)
    expected = (
        "PASS 8 selected-path sessions with extra and duplicate certificates, two anchor orders and 1 trust refusal",
        "PASS 36 ML-DSA-leaf matrix sessions: 3 schemes x 3 suites x direct/HRR x offered/not offered",
        "PASS 12 Ed25519-leaf matrix sessions: 3 suites x direct/HRR x offered/not offered; compression checked",
        "PASS 1 offered-but-disabled fallback session; 4 expected rejects (wrong CA/name for ML-DSA and Ed25519)",
    )
    if tuple(lines[1:]) != expected:
        raise SuiteFailure("summary_mismatch")
    return {"mldsa_sessions": 36, "ed25519_sessions": 12,
            "disabled_fallback_sessions": 1, "expected_rejects": 5,
            "selected_path_sessions": 8, "anchor_orders": 2}


def validate_ct(output: bytes, version: str, mode: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    suffix = ", http_fetch" if mode == "http_fetch" else ""
    summary = re.compile(
        rf"PASS {re.escape(version)} (?:0?[1-9]|[12][0-9]|3[01]) (?:{CT_MONTHS}) [0-9]{{4}} "
        rf"TLS 1\.3, group 4588, ML-DSA-65 proof, Ed25519 issuer{re.escape(suffix)}"
    )
    if (len(lines) != len(CT_CASES) + 1 or tuple(lines[:len(CT_CASES)]) != CT_CASES
            or summary.fullmatch(lines[-1]) is None):
        raise SuiteFailure("summary_mismatch")
    accepted = sum(line.endswith(" outcome=accepted") for line in CT_CASES)
    refused = len(CT_CASES) - accepted
    if (len(CT_CASES), accepted, refused) != (11, 5, 6):
        raise SuiteFailure("summary_mismatch")
    return {"cases": 11, "accepted": accepted, "refused": refused, "mode": mode}


def validate_ct_direct(output: bytes, version: str) -> dict[str, Any]:
    return validate_ct(output, version, "direct")


def validate_ct_http_fetch(output: bytes, version: str) -> dict[str, Any]:
    return validate_ct(output, version, "http_fetch")


def validate_ct_rotation(output: bytes, version: str) -> dict[str, Any]:
    lines = nonempty_lines(output)
    expected = []
    for bits in (44, 65, 87):
        prefix = f"PASS ML-DSA-{bits}"
        expected.append(f"{prefix} 9 offline checkpoint decisions")
        for label, outcome in (("new", "accepted"), ("old", "InsufficientScts"), ("absent", "InsufficientScts")):
            expected.append(f"{prefix} restart and HTTPS log={label}, outcome={outcome}")
    summary = (rf"PASS {re.escape(version)} (?:0?[1-9]|[12][0-9]|3[01]) (?:{CT_MONTHS}) [0-9]{{4}} "
               r"managed CT, 27 offline decisions and 9 HTTPS handshakes")
    if lines[:-1] != expected or not re.fullmatch(summary, lines[-1]):
        raise SuiteFailure("summary_mismatch")
    return {"decisions": 27, "accepted": 3, "refused": 6, "authorities": 3}


VALIDATORS = {
    "pq": validate_pq,
    "resume": validate_resume,
    "ticket": validate_ticket,
    "ech": validate_ech,
    "ech_dot": validate_ech_dot,
    "ech_dot_ct": validate_ech_dot_ct,
    "quic": validate_quic,
    "peers": validate_peers,
    "compression": validate_compression,
    "ct_direct": validate_ct_direct,
    "ct_http_fetch": validate_ct_http_fetch,
    "ct_rotation": validate_ct_rotation,
}


def validate_row(spec: RowSpec, result: ProcessResult, version: str | None = None) -> dict[str, Any]:
    outcome, exit_code = classify_process(result)
    row: dict[str, Any] = {"id": spec.row_id, "expected": spec.expected, "outcome": outcome}
    if exit_code not in (None, 0):
        row["exit_code"] = exit_code
    if outcome != "completed":
        return row
    try:
        for stream in (result.stdout, result.stderr):
            if any(re.match(rb"^\s*(?:SKIP|FAIL(?:ED)?)(?:\b|:)", line, re.IGNORECASE)
                   for line in stream.splitlines()):
                raise SuiteFailure("skip_or_failure_output")
        output = result.stdout + (b"\n" if result.stdout and result.stderr else b"") + result.stderr
        observed = VALIDATORS[spec.validator](output, version) if version is not None else VALIDATORS[spec.validator](output)
    except SuiteFailure as exc:
        row["outcome"] = exc.code
        return row
    row["outcome"] = "passed"
    row["observed"] = observed
    return row


def validate_binary(role: str, path: Path, env: dict[str, str]) -> str:
    if role == "armor":
        argv = (str(path), "--help")
    elif role == "zig":
        argv = (str(path), "version")
    elif role in ("openssl35", "openssl4"):
        argv = (str(path), "version")
    elif role == "curl":
        argv = (str(path), "--version")
    else:
        raise SuiteFailure("unknown_version_role")
    result = run_process(argv, cwd=ROOT, env=env, timeout_seconds=VERSION_TIMEOUT_SECONDS)
    return normalize_version(role, result)


def make_receipt(
    *,
    status: str,
    error_code: str | None,
    versions: dict[str, dict[str, str]],
    sources: dict[str, Any] | None,
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "suite": "armor-peer-suite",
        "status": status,
        "versions": versions,
        "python": {"version": sys.version.split()[0]},
        "sources": sources,
        "rows": rows,
    }
    if error_code is not None:
        receipt["error_code"] = error_code
    return receipt


def run_suite(arguments: argparse.Namespace) -> dict[str, Any]:
    expected = expected_rows()
    rows: list[dict[str, Any]] = []
    versions: dict[str, dict[str, str]] = {}
    resolved: dict[str, Path] = {}
    source_paths: list[str] = []
    source_before: dict[str, Any] | None = None
    failure_code: str | None = None
    overall_deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    try:
        if os.name != "posix":
            raise SuiteFailure("unsupported_platform")
        if not Path("/dev/full").is_char_device() or not os.access("/dev/full", os.W_OK):
            raise SuiteFailure("dev_full_unavailable")
        source_paths, source_before = source_snapshot(ROOT)
        resolved = {
            "armor": resolve_executable(arguments.armor),
            "zig": resolve_executable(arguments.zig),
            "openssl35": resolve_executable(arguments.openssl),
            "openssl4": resolve_executable(arguments.openssl4),
            "curl": resolve_executable(arguments.curl),
        }
        binary_before = {role: sha256_file(path) for role, path in resolved.items()}
        python_path = Path(sys.executable).resolve(strict=True)
        python_hash = sha256_file(python_path)
        cache_root = ROOT / ".zig-cache"
        cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-peer-suite-", dir=cache_root) as private:
            private_root = Path(private)
            private_root.chmod(0o700)
            private_home = private_root / "home"
            private_tmp = private_root / "tmp"
            private_cache = private_root / "cache"
            for directory in (private_home, private_tmp, private_cache):
                directory.mkdir(mode=0o700)
            env = minimal_environment(private_home, private_tmp, private_cache)

            versions["python"] = {
                "version": sys.version.split()[0],
                "sha256_before": python_hash,
                "sha256_after": None,
                "provenance": "not_asserted",
            }
            for role, fingerprint in binary_before.items():
                versions[role] = {"version": "not_checked", "sha256_before": fingerprint,
                                  "sha256_after": None, "provenance": "not_asserted"}
            for role, path in resolved.items():
                if time.monotonic() >= overall_deadline:
                    raise SuiteFailure("suite_timeout")
                versions[role]["version"] = validate_binary(role, path, env)
                if sha256_file(path) != binary_before[role]:
                    raise SuiteFailure("executable_drift")

            driver_root = private_root / "repository"
            driver_root.mkdir(mode=0o700)
            copy_public_inputs(ROOT, driver_root, source_paths)
            specs = driver_specs(
                python_executable=python_path,
                armor=resolved["armor"],
                zig=resolved["zig"],
                openssl35=resolved["openssl35"],
                openssl4=resolved["openssl4"],
                curl=resolved["curl"],
                driver_root=driver_root,
            )
            version_by_validator = {
                "pq": versions["openssl35"]["version"],
                "resume": versions["openssl35"]["version"],
                "ech": versions["openssl4"]["version"],
                "ech_dot": versions["openssl4"]["version"],
                "ech_dot_ct": versions["openssl4"]["version"],
                "quic": versions["openssl35"]["version"],
                "peers": versions["openssl35"]["version"],
                "compression": versions["openssl4"]["version"],
                "ct_direct": versions["openssl35"]["version"],
                "ct_http_fetch": versions["openssl4"]["version"],
                "ct_rotation": versions["openssl4"]["version"],
            }
            for index, spec in enumerate(specs):
                remaining = overall_deadline - time.monotonic()
                if remaining <= 0:
                    rows.append({"id": spec.row_id, "expected": spec.expected, "outcome": "timeout"})
                    rows.extend({"id": rest.row_id, "expected": rest.expected, "outcome": "not_run_after_failure"}
                                for rest in specs[index + 1:])
                    failure_code = "suite_timeout"
                    break
                timeout_seconds = min(spec.timeout_seconds, remaining)
                result = run_process(spec.command, cwd=driver_root, env=env, timeout_seconds=timeout_seconds)
                row = validate_row(spec, result, version_by_validator.get(spec.validator))
                rows.append(row)
                if row["outcome"] != "passed":
                    rows.extend({"id": rest.row_id, "expected": rest.expected, "outcome": "not_run_after_failure"}
                                for rest in specs[index + 1:])
                    failure_code = "row_failed"
                    break
    except SuiteFailure as exc:
        failure_code = exc.code
    except OSError:
        failure_code = "io_error"

    source_after: dict[str, Any] | None = None
    source_unchanged = False
    if source_before is not None:
        try:
            paths_after, source_after = source_snapshot(ROOT)
            source_unchanged = source_paths == paths_after and source_before == source_after
        except SuiteFailure:
            failure_code = failure_code or "source_check_failed"

    binary_unchanged = True
    for role, path in resolved.items():
        try:
            after = sha256_file(path)
        except OSError:
            after = "unavailable"
        versions.setdefault(role, {"version": "not_checked", "sha256_before": "unavailable",
                                  "provenance": "not_asserted"})["sha256_after"] = after
        unchanged = after != "unavailable" and after == versions[role].get("sha256_before")
        versions[role]["unchanged"] = unchanged
        binary_unchanged = binary_unchanged and unchanged
    if "python" in versions:
        try:
            python_after = sha256_file(Path(sys.executable).resolve())
        except OSError:
            python_after = "unavailable"
        versions["python"]["sha256_after"] = python_after
        versions["python"]["unchanged"] = python_after == python_hash
        binary_unchanged = binary_unchanged and versions["python"]["unchanged"]

    if source_before is not None and resolved:
        rows.append({
            "id": "inputs.stability",
            "expected": {"public_sources_unchanged": True, "executables_unchanged": True},
            "outcome": "passed" if source_unchanged and binary_unchanged else "source_drift",
            "observed": {"public_sources_unchanged": source_unchanged,
                         "executables_unchanged": binary_unchanged},
        })
        if not source_unchanged or not binary_unchanged:
            failure_code = "source_drift"
    not_run_outcome = "not_run_after_failure" if any(row["outcome"] != "not_run_preflight" for row in rows) else "not_run_preflight"
    for planned in expected:
        if not any(row["id"] == planned["id"] for row in rows):
            rows.append({"id": planned["id"], "expected": planned["expected"], "outcome": not_run_outcome})

    sources = None if source_before is None else {"before": source_before, "after": source_after}
    status = "passed" if failure_code is None else "failed"
    return make_receipt(status=status, error_code=failure_code, versions=versions,
                        sources=sources, rows=rows)


def main() -> int:
    args = build_parser().parse_args()
    old_umask = os.umask(0o077)
    previous_handlers: dict[int, Any] = {}

    def interrupted(signum: int, _frame: Any) -> None:
        signal.signal(signum, signal.SIG_IGN)
        raise SuiteFailure("interrupted")

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, interrupted)
        receipt = run_suite(args)
    except SuiteFailure as exc:
        receipt = make_receipt(status="failed", error_code=exc.code, versions={},
                               sources=None, rows=[])
    except BaseException:
        receipt = make_receipt(status="failed", error_code="internal_error", versions={},
                               sources=None, rows=[])
    finally:
        for signum, previous in previous_handlers.items():
            signal.signal(signum, previous)
        os.umask(old_umask)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0 if receipt["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
