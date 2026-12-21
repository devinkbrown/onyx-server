#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise a next-major ML-DSA signer over private local socket custody.

    python3 -B tools/armor_custody_interop.py \
        --signer .zig-cache/armor-custody/signer \
        --server .zig-cache/armor-custody/server \
        --armor zig-out/bin/armor \
        --openssl openssl [--qemu qemu-aarch64] [--go /path/to/go]

Disposable credentials, CRLs, state records, and optional Go build products
live under a private temporary directory in .zig-cache. The seed-only PKCS#8
value goes only to signer stdin. No traffic leaves local loopback.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import selectors
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import armor_go_pq_interop as go_peer
import armor_mldsa_crl_interop as crl_peer
import armor_mldsa_server_interop as server_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
SUITES = server_peer.SUITES
ECHO = server_peer.ECHO
STATE_RECORD = "issuer-crl-state"
MIN_CRL_NUMBER = crl_peer.FIRST_CRL_NUMBER
PAIR_START_TIMEOUT = 12
CHILD_FINISH_TIMEOUT = 15
MAX_CHILD_OUTPUT = 8192
LISTENING_RE = re.compile(rb"LISTENING (127\.0\.0\.1:[0-9]{1,5})\n\Z")
PRIVATE_PATHS: set[bytes] = set()


class HarnessFailure(RuntimeError):
    """Failure with a fixed, non-sensitive label."""


def require(condition: bool, label: str) -> None:
    if not condition:
        raise HarnessFailure(label)


def cache_directory() -> Path:
    cache = ROOT / ".zig-cache"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    return cache


def state_directory(work: Path, name: str) -> Path:
    path = work / name
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def process_command(runner: str | None, executable: Path, *args: object) -> list[str]:
    prefix = [runner] if runner is not None else []
    return [*prefix, str(executable), *(str(arg) for arg in args)]


@contextlib.contextmanager
def custody_pair(
    signer: Path,
    server: Path,
    runner: str | None,
    scheme: str,
    issuer_der: Path,
    signer_leaf_der: Path,
    server_leaf_der: Path,
    seed_only_pkcs8: bytes,
    crl_der: Path,
    minimum: int,
    state: Path,
    *,
    bootstrap: bool,
    refresh: tuple[Path, int] | None = None,
    checkpoint: bytes | None = None,
):
    """Start both processes with only their own seqpacket endpoint inherited."""
    require(len(seed_only_pkcs8) == 54 and
            seed_only_pkcs8[:22] == mldsa.seed_only_prefix(scheme),
            "noncanonical seed-only signer input")
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    signer_proc: subprocess.Popen[bytes] | None = None
    server_proc: subprocess.Popen[bytes] | None = None
    try:
        state_flag = "--bootstrap-crl-state" if bootstrap else "--crl-state"
        signer_args = process_command(
            runner, signer, left.fileno(), scheme, issuer_der, signer_leaf_der,
            "--crl", crl_der, minimum, state_flag, state,
        )
        if checkpoint is not None:
            signer_args.extend(("--crl-checkpoint", checkpoint.hex()))
        if refresh is not None:
            signer_args.extend(("--refresh-crl", str(refresh[0]), str(refresh[1])))
        server_args = process_command(
            runner, server, right.fileno(), scheme, issuer_der, server_leaf_der,
        )
        signer_proc = subprocess.Popen(
            signer_args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(left.fileno(),),
            close_fds=True,
        )
        left.close()
        require(signer_proc.stdin is not None, "signer stdin unavailable")
        try:
            signer_proc.stdin.write(seed_only_pkcs8)
            signer_proc.stdin.flush()
        except OSError:
            # Invalid seed/CRL cases may fail while this single bounded write
            # is in flight. The resulting child status is checked by the case.
            pass
        finally:
            try:
                signer_proc.stdin.close()
            except OSError:
                pass

        server_proc = subprocess.Popen(
            server_args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(right.fileno(),),
            close_fds=True,
        )
        right.close()
        yield signer_proc, server_proc
    finally:
        left.close()
        right.close()
        for proc in (server_proc, signer_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc is not None:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()


def wait_for_listening(proc: subprocess.Popen[bytes]) -> tuple[str, bytes]:
    require(proc.stdout is not None, "server stdout unavailable")
    fd = proc.stdout.fileno()
    line = bytearray()
    deadline = time.monotonic() + PAIR_START_TIMEOUT
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            if not selector.select(min(0.1, max(0.0, deadline - time.monotonic()))):
                continue
            chunk = os.read(fd, 1)
            if not chunk:
                break
            line.extend(chunk)
            require(len(line) <= 128, "server startup output exceeded its fixed bound")
            if chunk == b"\n":
                break
    match = LISTENING_RE.fullmatch(bytes(line))
    require(match is not None, "server did not announce one loopback listener")
    address = match.group(1).decode("ascii")
    port = int(address.rsplit(":", 1)[1])
    require(1 <= port <= 65535, "server announced an invalid loopback port")
    return address, bytes(line)


def finish_pair(
    signer_proc: subprocess.Popen[bytes],
    server_proc: subprocess.Popen[bytes],
    first_server_line: bytes,
) -> tuple[int, int, bytes, bytes, bytes, bytes]:
    try:
        signer_status = signer_proc.wait(timeout=CHILD_FINISH_TIMEOUT)
        server_status = server_proc.wait(timeout=CHILD_FINISH_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise HarnessFailure("custody children did not terminate within the fixed bound") from None
    signer_out = signer_proc.stdout.read() if signer_proc.stdout is not None else b""
    signer_err = signer_proc.stderr.read() if signer_proc.stderr is not None else b""
    server_out = first_server_line + (server_proc.stdout.read() if server_proc.stdout is not None else b"")
    server_err = server_proc.stderr.read() if server_proc.stderr is not None else b""
    return signer_status, server_status, signer_out, signer_err, server_out, server_err


def child_outputs_are_private(
    outputs: tuple[bytes, ...],
    work: Path,
    seed_values: tuple[bytes, ...],
) -> None:
    paths = (str(work).encode("utf-8"),)
    for output in outputs:
        require(len(output) <= MAX_CHILD_OUTPUT, "child output exceeded its fixed bound")
        require(not any(path and path in output for path in paths),
                "child output exposed a temporary path")
        require(not any(path and path in output for path in PRIVATE_PATHS),
                "child output exposed a configured path")
        require(not any(seed and seed in output for seed in seed_values),
                "child output exposed seed bytes")
        for seed in seed_values:
            require(seed.hex().encode("ascii") not in output.lower(),
                    "child output exposed seed text")


def check_success_receipts(
    result: tuple[int, int, bytes, bytes, bytes, bytes],
    *,
    scheme: str,
    hrr: bool,
    generation: str,
    echoed: int,
    work: Path,
    seed_values: tuple[bytes, ...] = (),
) -> bytes:
    """Check the complete signer/server success receipt pair and return listener line."""
    signer_status, server_status, signer_out, signer_err, server_out, server_err = result
    child_outputs_are_private((signer_out, signer_err, server_out, server_err), work, seed_values)
    require(signer_err == b"" and server_err == b"",
            "successful custody children emitted a diagnostic")
    require(signer_status == 0 and signer_out == f"SIGNED {scheme}\n".encode("ascii"),
            "signer did not return the exact success receipt")
    listener, separator, pass_receipt = server_out.partition(b"\n")
    listener += b"\n"
    require(separator == b"\n" and LISTENING_RE.fullmatch(listener) is not None,
            "server did not return one loopback listener receipt")
    expected = f"{server_peer.pass_line(scheme, hrr, generation, echoed)}\n".encode("ascii")
    require(server_status == 0 and pass_receipt == expected,
            "server did not return the exact acceptance receipt")
    return listener


def check_refusal_receipts(
    result: tuple[int, int, bytes, bytes, bytes, bytes],
    *,
    work: Path,
    seed_values: tuple[bytes, ...] = (),
    expected_server_stdout: bytes = b"",
    expected_signer_output: bytes | None = None,
    expected_server_error: str | tuple[str, ...] | None = None,
) -> None:
    """Check bounded failures and prove no listener/PASS was emitted."""
    signer_status, server_status, signer_out, signer_err, server_out, server_err = result
    child_outputs_are_private((signer_out, signer_err, server_out, server_err), work, seed_values)
    require(server_status == 1 and server_out == expected_server_stdout,
            "server refusal opened a listener or emitted a success receipt")
    if expected_signer_output is None:
        require(signer_status == 1 and signer_out == b"" and
                signer_err == b"armor_custody_signer: failed\n",
                "signer refusal emitted a success or cancellation receipt")
    else:
        require(signer_status == 0 and signer_out == expected_signer_output and signer_err == b"",
                "signer cancellation receipt or exit status was incorrect")
    if expected_server_error is None:
        expected_errors = ("InternalError",) if expected_server_stdout else ("EmptyOrEof", "PeerClosed")
    elif isinstance(expected_server_error, str):
        expected_errors = (expected_server_error,)
    else:
        expected_errors = expected_server_error
    valid_server_diagnostics = tuple(
        f"armor_custody_server: {error}\n".encode("ascii") for error in expected_errors
    )
    require(server_err in valid_server_diagnostics,
            "server refusal did not return its exact bounded typed diagnostic")


def checked_helper(call, label: str):
    try:
        return call()
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
        # Other drivers may include peer output in their exceptions.
        raise HarnessFailure(label) from None


def openssl_echo(
    openssl: str,
    address: str,
    ca_cert: Path,
    suite: str,
    hrr: bool,
    expected_leaf: Path,
    scheme: str,
) -> None:
    args = server_peer.openssl_client_args(openssl, address, ca_cert, suite, hrr)
    # The peer sends close_notify after its single echo. Do not let EOF
    # on the test client's stdin terminate its read side before that echo.
    try:
        result = subprocess.run(
            (*args, "-ign_eof"), input=ECHO, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=25,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise HarnessFailure("OpenSSL echo did not complete") from None
    require(result.returncode == 0, "OpenSSL echo client failed")
    checked_helper(
        lambda: server_peer.check_open_ssl_session(
            result.stdout, expected_leaf, scheme, suite, hrr, ECHO,
        ),
        "OpenSSL session failed the expected echo, certificate or negotiation checks",
    )
    alerts = [line for line in result.stdout.splitlines()
              if line.startswith(b"<<< ") and b"Alert" in line and b"close_notify" in line]
    require(len(alerts) == 1, "expected a single incoming TLS close notification")


def armor_json(
    armor: Path,
    address: str,
    ca_cert: Path,
    scheme: str,
    hrr: bool,
) -> dict:
    args = server_peer.armor_client_args(armor, address, ca_cert, hrr=hrr, strict_mldsa=True)
    value = checked_helper(
        lambda: pq.run_json(*args),
        "strict Armor JSON client failed",
    )
    checked_helper(
        lambda: server_peer.check_armor_json(value, scheme, hrr),
        "strict Armor peer JSON verification failed",
    )
    return value


def record_bytes(state: Path) -> bytes:
    record = state / STATE_RECORD
    require(record.is_file() and not record.is_symlink(), "CRL state record is missing or unsafe")
    metadata = record.stat()
    require(metadata.st_nlink == 1 and metadata.st_size > 0 and metadata.st_size <= 512 and
            metadata.st_mode & 0o7777 == 0o600,
            "CRL state record has unsafe custody")
    return record.read_bytes()


def positive_case(
    openssl: str,
    armor: Path,
    signer: Path,
    server: Path,
    runner: str | None,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, dict[str, object]],
    scheme: str,
    suite: str,
    hrr: bool,
    *,
    peer: str,
    state_name: str,
    crl: Path,
    minimum: int = MIN_CRL_NUMBER,
    bootstrap: bool = True,
) -> None:
    pair = identity[scheme]
    key = pair["key_a"]
    leaf = pair["leaf_a"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    seed_only = key["encoded"]
    assert isinstance(seed_only, bytes)
    state = state_directory(work, state_name)
    with custody_pair(
        signer, server, runner, scheme, ca["der"], leaf["der"], leaf["der"],
        seed_only, crl, minimum, state, bootstrap=bootstrap,
    ) as (signer_proc, server_proc):
        address, listening = wait_for_listening(server_proc)
        if peer == "openssl":
            openssl_echo(
                openssl, address, ca["cert"], suite, hrr,
                leaf["der"], scheme,
            )
        elif peer == "armor":
            armor_json(armor, address, ca["cert"], scheme, hrr)
        else:
            raise HarnessFailure("unknown acceptance peer")
        result = finish_pair(signer_proc, server_proc, listening)
    check_success_receipts(
        result,
        scheme=scheme,
        hrr=hrr,
        generation="A",
        echoed=len(ECHO) if peer == "openssl" else 0,
        work=work,
        seed_values=(seed_only[22:],),
    )
    require(listening.startswith(b"LISTENING 127.0.0.1:"), "listener was not loopback")
    record_bytes(state)


def refusal_case(
    signer: Path,
    server: Path,
    runner: str | None,
    work: Path,
    scheme: str,
    issuer_der: Path,
    signer_leaf_der: Path,
    server_leaf_der: Path,
    seed_only: bytes,
    crl_der: Path,
    minimum: int,
    state: Path,
    *,
    bootstrap: bool,
    refresh: tuple[Path, int] | None = None,
    expected_server_stdout: bytes = b"",
    expected_signer_output: bytes | None = None,
    expected_server_error: str | tuple[str, ...] | None = None,
) -> None:
    with custody_pair(
        signer, server, runner, scheme, issuer_der, signer_leaf_der, server_leaf_der,
        seed_only, crl_der, minimum, state, bootstrap=bootstrap, refresh=refresh,
    ) as (signer_proc, server_proc):
        result = finish_pair(signer_proc, server_proc, b"")
    check_refusal_receipts(
        result,
        work=work,
        seed_values=(seed_only[22:],),
        expected_server_stdout=expected_server_stdout,
        expected_signer_output=expected_signer_output,
        expected_server_error=expected_server_error,
    )


def cancellation_case(
    signer: Path,
    server: Path,
    runner: str | None,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, dict[str, object]],
    crl_der: Path,
) -> None:
    pair = identity["mldsa65"]
    key, leaf = pair["key_a"], pair["leaf_a"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    seed_only = key["encoded"]
    assert isinstance(seed_only, bytes)
    state = state_directory(work, "cancel-state")
    with custody_pair(
        signer, server, runner, "mldsa65", ca["der"], leaf["der"], leaf["der"],
        seed_only, crl_der, MIN_CRL_NUMBER, state, bootstrap=True,
    ) as (signer_proc, server_proc):
        address, listening = wait_for_listening(server_proc)
        host, port_text = address.rsplit(":", 1)
        require(host == "127.0.0.1", "cancellation target was not loopback")
        try:
            with socket.create_connection((host, int(port_text)), timeout=3):
                pass
        except OSError:
            raise HarnessFailure("local cancellation connection failed") from None
        signer_status, server_status, signer_out, signer_err, server_out, server_err = finish_pair(
            signer_proc, server_proc, listening,
        )
    check_refusal_receipts(
        (signer_status, server_status, signer_out, signer_err, server_out, server_err),
        work=work,
        seed_values=(seed_only[22:],),
        expected_server_stdout=listening,
        expected_signer_output=b"CANCELLED\n",
        expected_server_error="ConnectionClosed",
    )
    record_bytes(state)


def make_credentials(
    openssl: str,
    work: Path,
) -> tuple[dict[str, Path], dict[str, dict[str, dict[str, object]]], Path, Path]:
    ca = mldsa.create_ca(
        openssl, work, "custody-ed25519-root", "/CN=Onyx Armor Signer Custody Interop CA",
        with_ski=True,
    )
    crl_peer.configure_crl_ca(openssl, ca)
    identities: dict[str, dict[str, dict[str, object]]] = {}
    for scheme in SCHEMES:
        pair: dict[str, dict[str, object]] = {}
        for generation in ("a", "b"):
            key = mldsa.generate_seed_only_key(openssl, work, scheme, f"custody-{scheme}-{generation}")
            leaf = mldsa.issue_leaf(
                openssl, work, ca, key, f"custody-{scheme}-{generation}", "server", san="localhost",
            )
            checked_helper(lambda leaf=leaf: server_peer.check_leaf(openssl, ca, leaf),
                           "generated server leaf profile was invalid")
            pair[f"key_{generation}"] = key
            pair[f"leaf_{generation}"] = leaf
        identities[scheme] = pair
    clean_obj = crl_peer.generate_crl(openssl, ca, work, "custody-clean", verify_cert=ca["cert"])
    clean_crl = Path(clean_obj["der"])
    crl_peer.revoke_leaf(openssl, ca, identities["mldsa65"]["leaf_a"])
    revoked_obj = crl_peer.generate_crl(openssl, ca, work, "custody-revoked", verify_cert=ca["cert"])
    revoked_crl = Path(revoked_obj["der"])
    require(int(revoked_obj["number"]) == int(clean_obj["number"]) + 1,
            "revocation CRL number did not advance exactly once")

    # The certificate DER and CRLs are the only fixture files children receive.
    # Remove every generated private-key file before any listener can start.
    private_paths = [ca["key"]]
    for pair in identities.values():
        for generation in ("a", "b"):
            private_paths.append(pair[f"key_{generation}"]["path"])
    for path in private_paths:
        require(isinstance(path, Path), "private fixture path was invalid")
        path.unlink()
    return ca, identities, clean_crl, revoked_crl


def version_checks(openssl: str, signer: Path, server: Path, armor: Path,
                   qemu: str | None, go_bin: Path | None) -> str:
    require(sys.platform == "linux", "custody interoperability requires Linux")
    for executable in (signer, server, armor):
        require(executable.is_file() and os.access(executable, os.X_OK),
                "a required executable is unavailable")
    if qemu is not None:
        qemu_path = Path(qemu)
        require(qemu_path.is_file() and os.access(qemu_path, os.X_OK), "QEMU executable is unavailable")
    if go_bin is not None:
        require(go_bin.is_file() and os.access(go_bin, os.X_OK), "Go executable is unavailable")
    version = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    require(version.startswith(("OpenSSL 3.5.9", "OpenSSL 4.1.1")),
            "OpenSSL 3.5.9 or 4.1.1 is required")
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    require(server_peer.GROUP in groups and
            all(mldsa.SCHEMES[scheme][0] in algorithms for scheme in SCHEMES),
            "OpenSSL lacks a required hybrid group or ML-DSA scheme")
    return version.splitlines()[0]


def go_version(go_bin: Path, work: Path) -> dict[str, str]:
    env = go_peer.go_env(work)
    env["GOCACHE"] = str(work / "go-cache")
    env["GOPROXY"] = "off"
    try:
        result = subprocess.run(
            (str(go_bin), "version"), cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise HarnessFailure("optional Go version check failed") from None
    text = result.stdout.decode("ascii", "replace")
    match = re.search(r"\bgo version go(\d+)\.(\d+)(?:\.(\d+))?\b", text)
    require(result.returncode == 0 and match is not None and
            (int(match.group(1)), int(match.group(2))) >= (1, 27),
            "Go 1.27 or newer is required for optional Go acceptance")
    env["CGO_ENABLED"] = "0"
    env["GOTOOLCHAIN"] = "local"
    env["GOWORK"] = "off"
    return env


def go_echo_cases(
    signer: Path,
    server: Path,
    runner: str | None,
    go_bin: Path,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, dict[str, object]]],
    crl: Path,
) -> int:
    env = go_version(go_bin, work)
    peer_path = work / "armor-go-pq-peer"
    try:
        go_peer.build_peer(go_bin, peer_path, env)
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        raise HarnessFailure("optional Go peer build failed") from None
    passed = 0
    for scheme in SCHEMES:
        pair = identities[scheme]
        key, leaf = pair["key_a"], pair["leaf_a"]
        assert isinstance(key, dict) and isinstance(leaf, dict)
        state = state_directory(work, f"go-state-{scheme}")
        with custody_pair(
            signer, server, runner, scheme, ca["der"], leaf["der"], leaf["der"],
            key["encoded"], crl, MIN_CRL_NUMBER, state, bootstrap=True,
        ) as (signer_proc, server_proc):
            address, listening = wait_for_listening(server_proc)
            try:
                result = subprocess.run(
                    (str(peer_path), "client", address, str(ca["cert"]), "decline"),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=20,
                    check=False,
                    env=env,
                    cwd=ROOT,
                )
            except (OSError, subprocess.TimeoutExpired):
                raise HarnessFailure("optional Go TLS peer exceeded its fixed bound") from None
            require(result.returncode == 0 and result.stderr == b"",
                    "optional Go TLS peer failed")
            lines = [line for line in result.stdout.splitlines() if line.startswith(b"{")]
            require(len(lines) == 1, "optional Go peer report was missing")
            try:
                report = json.loads(lines[0])
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise HarnessFailure("optional Go peer report was invalid") from None
            checked_helper(
                lambda: go_peer.check_go_state(
                    report, expected_hrr=False, local_cert_count=0, peer_cert_count=1,
                    verified_chain_count=1, echo_verified=True,
                ),
                "optional Go peer did not verify the exact TLS session",
            )
            require(report.get("signature_id") == 0 and report.get("signature_name") == "none",
                    "optional Go peer unexpectedly presented a client certificate")
            signer_status, server_status, signer_out, signer_err, server_out, server_err = finish_pair(
                signer_proc, server_proc, listening,
            )
        child_outputs_are_private(
            (signer_out, signer_err, server_out, server_err, result.stdout, result.stderr),
            work,
            (key["encoded"][22:],),
        )
        check_success_receipts(
            (signer_status, server_status, signer_out, signer_err, server_out, server_err),
            scheme=scheme,
            hrr=False,
            generation="A",
            echoed=len(go_peer.ECHO),
            work=work,
            seed_values=(key["encoded"][22:],),
        )
        record_bytes(state)
        passed += 1
    return passed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", required=True, type=Path,
                        help="next-major isolated ML-DSA signer executable")
    parser.add_argument("--server", required=True, type=Path,
                        help="next-major signer-backed TLS server executable")
    parser.add_argument("--armor", required=True, type=Path, help="Armor client executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    parser.add_argument("--qemu", type=Path, help="optional runner for signer and server only")
    parser.add_argument("--go", type=Path, help="optional Go 1.27+ executable")
    args = parser.parse_args()
    signer, server, armor = args.signer.resolve(), args.server.resolve(), args.armor.resolve()
    qemu = str(args.qemu.resolve()) if args.qemu is not None else None
    go_bin = args.go.resolve() if args.go is not None else None
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    PRIVATE_PATHS.update(
        str(path).encode("utf-8")
        for path in (signer, server, armor, args.qemu.resolve() if args.qemu is not None else None,
                     go_bin, Path(openssl) if "/" in openssl else None)
        if path is not None
    )

    old_umask = os.umask(0o077)
    try:
        cache = cache_directory()
        version_checks(openssl, signer, server, armor, qemu, go_bin)
        with tempfile.TemporaryDirectory(prefix="armor-custody-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            ca, identities, clean_crl, revoked_crl = make_credentials(openssl, work)

            openssl_passes = 0
            for scheme in SCHEMES:
                for suite in SUITES:
                    for hrr in (False, True):
                        label = f"positive-openssl-{scheme}-{SUITES.index(suite)}-{'hrr' if hrr else 'direct'}"
                        positive_case(
                            openssl, armor, signer, server, qemu, work, ca, identities,
                            scheme, suite, hrr,
                            peer="openssl", state_name=label, crl=clean_crl,
                        )
                        openssl_passes += 1

            armor_passes = 0
            for scheme in SCHEMES:
                for hrr in (False, True):
                    label = f"positive-armor-{scheme}-{'hrr' if hrr else 'direct'}"
                    positive_case(
                        openssl, armor, signer, server, qemu, work, ca, identities,
                        scheme, SUITES[0], hrr,
                        peer="armor", state_name=label, crl=clean_crl,
                    )
                    armor_passes += 1

            mismatch_key = identities["mldsa65"]["key_b"]["encoded"]
            leaf_a = identities["mldsa65"]["leaf_a"]["der"]
            leaf_b = identities["mldsa65"]["leaf_b"]["der"]
            mismatch_state = state_directory(work, "mismatch-state")
            refusal_case(
                signer, server, qemu, work, "mldsa65", ca["der"], leaf_b, leaf_a,
                mismatch_key, clean_crl, MIN_CRL_NUMBER, mismatch_state, bootstrap=True,
                expected_server_error="IdentityMismatch",
            )

            wrong_seed_state = state_directory(work, "wrong-seed-state")
            refusal_case(
                signer, server, qemu, work, "mldsa65", ca["der"], leaf_a, leaf_a,
                mismatch_key, clean_crl, MIN_CRL_NUMBER, wrong_seed_state, bootstrap=True,
            )

            # The first refusal consumes a newer, correctly signed CRL and
            # persists that authenticated floor. A separate valid leaf lets us
            # build the byte-exact reference record for that same CRL.
            revoked_state = state_directory(work, "revoked-state")
            revoked_key = identities["mldsa65"]["key_a"]["encoded"]
            revoked_leaf = identities["mldsa65"]["leaf_a"]["der"]
            with custody_pair(
                signer, server, qemu, "mldsa65", ca["der"], revoked_leaf, revoked_leaf,
                revoked_key, clean_crl, MIN_CRL_NUMBER, revoked_state, bootstrap=True,
            ) as (signer_proc, server_proc):
                initial_address, initial_listening = wait_for_listening(server_proc)
                openssl_echo(
                    openssl, initial_address, ca["cert"], SUITES[0], False,
                    revoked_leaf, "mldsa65",
                )
                initial_result = finish_pair(signer_proc, server_proc, initial_listening)
            check_success_receipts(
                initial_result,
                scheme="mldsa65",
                hrr=False,
                generation="A",
                echoed=len(ECHO),
                work=work,
                seed_values=(revoked_key[22:],),
            )
            before_revoked = record_bytes(revoked_state)
            refusal_case(
                signer, server, qemu, work, "mldsa65", ca["der"], revoked_leaf, revoked_leaf,
                revoked_key, revoked_crl, MIN_CRL_NUMBER, revoked_state, bootstrap=False,
            )
            after_revoked = record_bytes(revoked_state)
            require(after_revoked != before_revoked,
                    "accepted revocation list did not durably advance CRL state")

            reference_state = state_directory(work, "revoked-reference-state")
            # Bootstrap the higher CRL against leaf B in a real accepted TLS
            # run. The helper above uses A for ordinary matrix cases, so this
            # reference has its own explicitly paired process launch.
            ref_key = identities["mldsa65"]["key_b"]["encoded"]
            ref_leaf = identities["mldsa65"]["leaf_b"]["der"]
            with custody_pair(
                signer, server, qemu, "mldsa65", ca["der"], ref_leaf, ref_leaf,
                ref_key, revoked_crl, MIN_CRL_NUMBER, reference_state, bootstrap=True,
            ) as (signer_proc, server_proc):
                ref_address, ref_listening = wait_for_listening(server_proc)
                armor_json(armor, ref_address, ca["cert"], "mldsa65", False)
                ref_status, ref_server_status, ref_signer_out, ref_signer_err, ref_server_out, ref_server_err = finish_pair(
                    signer_proc, server_proc, ref_listening,
                )
            check_success_receipts(
                (ref_status, ref_server_status, ref_signer_out, ref_signer_err,
                 ref_server_out, ref_server_err),
                scheme="mldsa65",
                hrr=False,
                generation="A",
                echoed=0,
                work=work,
                seed_values=(ref_key[22:],),
            )
            require(record_bytes(reference_state) == after_revoked,
                    "refused revoked handshake did not retain the durable accepted CRL image")

            stale_state_before = record_bytes(revoked_state)
            refusal_case(
                signer, server, qemu, work, "mldsa65", ca["der"], ref_leaf, ref_leaf,
                ref_key, clean_crl, MIN_CRL_NUMBER, revoked_state, bootstrap=False,
            )
            require(record_bytes(revoked_state) == stale_state_before,
                    "rollback refusal changed the durable CRL state")

            cancellation_case(signer, server, qemu, work, ca, identities, clean_crl)

            go_passes = 0
            if go_bin is not None:
                go_passes = go_echo_cases(
                    signer, server, qemu, go_bin, work, ca, identities, clean_crl,
                )

        require(openssl_passes == 18 and armor_passes == 6 and
                (go_bin is None or go_passes == 3), "custody acceptance pass-count mismatch")
        summary = (
            "PASS Armor signer custody acceptance: 18 OpenSSL direct/HRR echoes "
            "(3 schemes x 3 TLS 1.3 suites x 2 flows), 6 strict Armor JSON handshakes, "
            "leaf mismatch, wrong seed, revoked-CRL refusal and rollback with durable state, "
            "and polite pre-ClientHello cancellation"
        )
        if go_bin is not None:
            summary += f", {go_passes} Go verified echoes"
        print(summary)
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # HarnessFailure and the helper exception types are deliberately
        # rendered without subprocess output, local paths, or TLS transcripts.
        label = str(exc) if isinstance(exc, HarnessFailure) else "a local interoperability command failed"
        sys.exit(f"FAIL Armor signer custody interop: {label}")
