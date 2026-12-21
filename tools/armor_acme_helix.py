#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise two Linux Helix adoptions with cached local Pebble ARI advice.

This bounded fixture uses one disposable Pebble CA, one Onyx daemon, and only
loopback listeners. It issues a fresh Pebble leaf, starts the daemon with ARI
enabled and a one-day local threshold, then sends SIGUSR2 twice and verifies
the worker continues using the same accepted advisory without another GET.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
import contextlib
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

import armor_acme_interop as interop

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"
EVIDENCE_TIMEOUT = 90.0
ADOPTION_MARKER = "Helix resume — adopting listen fd"
ADVISORY_MARKER = "acme renewal advisory accepted"
NOT_DUE_MARKER = "acme renewal not due"


class FixtureFailure(RuntimeError):
    """Fixed, credential-free diagnostics from this local fixture."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FixtureFailure(message)


def wait_for_marker(log_path: Path, child: subprocess.Popen, marker: str,
                    count: int = 1, timeout: float = EVIDENCE_TIMEOUT) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        contents = log_path.read_text(errors="replace") if log_path.exists() else ""
        if contents.count(marker) >= count:
            require(child.poll() is None, "fixture child exited before evidence completed")
            return contents
        if child.poll() is not None:
            raise FixtureFailure("fixture child exited before evidence completed")
        time.sleep(0.1)
    raise FixtureFailure("timed out waiting for bounded fixture evidence")


def stop_child_group(child: subprocess.Popen | None, group_id: int | None = None) -> None:
    if child is None:
        return
    pgid = child.pid if group_id is None else group_id
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=3)
    except subprocess.TimeoutExpired:
        raise FixtureFailure("fixture process group did not stop") from None


@contextlib.contextmanager
def child_group(log_path: Path, *args: str | Path, cwd: Path,
                env: dict[str, str]) -> Iterator[tuple[subprocess.Popen, int]]:
    """Run a fixture child in its own process group and always kill descendants."""
    with log_path.open("wb") as output:
        child = subprocess.Popen(
            args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        group_id = child.pid
        try:
            require(os.getpgid(child.pid) == group_id,
                    "fixture child did not enter its private process group")
            yield child, group_id
        finally:
            stop_child_group(child, group_id)


def group_identity(child: subprocess.Popen) -> tuple[int, int]:
    require(child.poll() is None, "daemon exited during Helix adoption")
    try:
        return child.pid, os.getpgid(child.pid)
    except ProcessLookupError:
        raise FixtureFailure("daemon process group disappeared during Helix adoption") from None


def validate_initial_advice(log: str, pebble_reads: int) -> int:
    require(log.count(ADVISORY_MARKER) == 1,
            "daemon did not accept exactly one ARI advisory before Helix")
    no_due = log.count(NOT_DUE_MARKER)
    require(no_due >= 1, "daemon did not complete a not-due check before Helix")
    require(pebble_reads == 1, "Pebble did not observe exactly one ARI renewalInfo GET")
    return no_due


def validate_adoption_advice(log: str, previous_not_due: int, pebble_reads: int) -> int:
    require(log.count(ADVISORY_MARKER) == 1,
            "daemon re-accepted an ARI advisory during Helix")
    no_due = log.count(NOT_DUE_MARKER)
    require(no_due >= previous_not_due + 1,
            "ACME worker did not complete a not-due check after Helix")
    require(pebble_reads == 1, "ACME worker re-polled Pebble after Helix")
    return no_due


def free_ports(count: int) -> tuple[int, ...]:
    reservations: list[socket.socket] = []
    try:
        for _ in range(count):
            reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reservation.bind((LOOPBACK, 0))
            reservations.append(reservation)
        return tuple(int(reservation.getsockname()[1]) for reservation in reservations)
    finally:
        for reservation in reservations:
            reservation.close()


def run_fixture(daemon_source: Path, armor: Path, pebble: Path, ssl_bin: str,
                issuer: str) -> None:
    require(sys.platform.startswith("linux"), "requires Linux Helix SIGUSR2 semantics")
    require(interop.API_HOST.startswith("127."), "Pebble API fixture is not loopback-bound")

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-acme-helix-", dir=cache) as temporary:
            work = Path(temporary)
            daemon = work / "onyx-server"
            shutil.copy2(daemon_source, daemon)
            api_cert, api_key = work / "api.pem", work / "api.key"
            leaf_cert, leaf_key = work / "leaf.pem", work / "leaf.key"
            root_cert = work / "root.pem"
            account_key = work / "acme-account.key.pem"
            pebble_config = work / "pebble.json"
            server_config = work / "onyx.toml"
            pebble_log = work / "pebble.log"
            issue_log = work / "daemon-issue.log"
            daemon_log = work / "daemon-helix.log"

            interop.generate_initial_certificates(ssl_bin, api_cert, api_key, leaf_cert, leaf_key)
            initial_cert = leaf_cert.read_bytes()
            initial_key = leaf_key.read_bytes()

            api_port, management_port, http_port, tls_port, irc_port, metrics_port = free_ports(6)
            interop.pebble_config(
                pebble_config, api_port, management_port, http_port, tls_port,
                api_cert, api_key, issuer,
            )

            interop.write_config_for_threshold(
                server_config,
                irc_port=irc_port,
                tls_port=tls_port,
                metrics_port=metrics_port,
                http_port=http_port,
                api_port=api_port,
                api_cert=api_cert,
                account_key=account_key,
                mode="tls-alpn-01",
                renew_before_days=30,
                dns_hook=None,
                renewal_info=False,
                check_interval="2s",
            )

            local_env = {
                **os.environ,
                "TMPDIR": str(work),
                "NO_PROXY": f"{interop.API_HOST},localhost,{LOOPBACK}",
                "no_proxy": f"{interop.API_HOST},localhost,{LOOPBACK}",
            }
            pebble_env = {
                **local_env,
                "PEBBLE_VA_NOSLEEP": "1",
                "PEBBLE_WFE_NONCEREJECT": "0",
                "PEBBLE_AUTHZREUSE": "0",
                "PEBBLE_CHAIN_LENGTH": "1",
                "PEBBLE_ALTERNATE_ROOTS": "0",
            }

            with child_group(pebble_log, pebble, "-config", pebble_config,
                             cwd=work, env=pebble_env) as (ca, _):
                interop.wait_for_root(ssl_bin, ca, api_cert, management_port, root_cert)

                # The initial two-day leaf is deliberately due at 30 days. Stop
                # this worker immediately after its single local Pebble issuance.
                with child_group(issue_log, daemon, server_config,
                                 cwd=work, env=local_env) as (issuer_daemon, _):
                    issue_log_text = interop.wait_renewal(
                        issue_log, issuer_daemon, "renewal wrote certs"
                    )
                    require(issue_log_text.count("renewal wrote certs") == 1,
                            "initial fixture did not complete exactly one issuance")
                issued_cert, issued_key = interop.verify_issued_identity(
                    ssl_bin, leaf_cert, leaf_key, root_cert
                )
                require(issued_cert != initial_cert and issued_key != initial_key,
                        "initial fixture did not replace the leaf and key")
                interop.check_private_mode(leaf_key, "issued leaf private key")
                interop.check_private_mode(account_key, "ACME account private key")
                account_bytes = account_key.read_bytes()

                # The fresh 45-day leaf is outside the one-day local threshold.
                interop.write_config_for_threshold(
                    server_config,
                    irc_port=irc_port,
                    tls_port=tls_port,
                    metrics_port=metrics_port,
                    http_port=http_port,
                    api_port=api_port,
                    api_cert=api_cert,
                    account_key=account_key,
                    mode="tls-alpn-01",
                    renew_before_days=1,
                    dns_hook=None,
                    renewal_info=True,
                    check_interval="2s",
                )
                require(
                    interop.certificate_not_after_unix(ssl_bin, leaf_cert) - int(time.time()) > 86400,
                    "fresh Pebble leaf is not outside the one-day local threshold",
                )
                cert_id = interop.local_certificate_id(ssl_bin, leaf_cert)
                baseline_reads = interop.pebble_ari_read_count(pebble_log)

                with child_group(daemon_log, daemon, server_config,
                                 cwd=work, env=local_env) as (server, group_id):
                    startup_log = wait_for_marker(daemon_log, server, ADVISORY_MARKER)
                    startup_log = wait_for_marker(daemon_log, server, NOT_DUE_MARKER)
                    accepted_reads = interop.pebble_ari_read_count(pebble_log) - baseline_reads
                    validate_initial_advice(startup_log, accepted_reads)
                    interop.check_no_cert_id_in_log(
                        startup_log, (cert_id,), "daemon logged an ACME CertID"
                    )
                    interop.check_armor_session(armor, root_cert, tls_port, issuer)
                    require(interop.wait_served_identity(tls_port, root_cert, leaf_cert),
                            "daemon did not serve the fresh Pebble leaf")
                    require(leaf_cert.read_bytes() == issued_cert and leaf_key.read_bytes() == issued_key,
                            "ARI no-due check changed the active leaf or private key")
                    require(account_key.read_bytes() == account_bytes,
                            "ARI no-due check changed the persistent account key")
                    expected_identity = (server.pid, group_id)
                    require(group_identity(server) == expected_identity,
                            "daemon did not stay in its private process group")
                    print("PASS: one accepted local ARI advisory and a not-due worker check", flush=True)

                    for sequence in (1, 2):
                        log_before = daemon_log.read_text(errors="replace")
                        adoption_count = log_before.count(ADOPTION_MARKER)
                        no_due_before = log_before.count(NOT_DUE_MARKER)
                        server.send_signal(signal.SIGUSR2)
                        adopted_log = wait_for_marker(
                            daemon_log, server, ADOPTION_MARKER, adoption_count + 1
                        )
                        require(adopted_log.count(ADOPTION_MARKER) == adoption_count + 1,
                                "daemon logged an unexpected Helix adoption count")
                        require(group_identity(server) == expected_identity,
                                "Helix changed the daemon PID or child process group")
                        not_due_after_adoption = adopted_log.count(NOT_DUE_MARKER)
                        adopted_log = wait_for_marker(
                            daemon_log, server, NOT_DUE_MARKER, not_due_after_adoption + 1
                        )
                        reads = interop.pebble_ari_read_count(pebble_log) - baseline_reads
                        validate_adoption_advice(adopted_log, not_due_after_adoption, reads)
                        interop.check_no_cert_id_in_log(
                            adopted_log, (cert_id,), "daemon logged an ACME CertID"
                        )
                        require(leaf_cert.read_bytes() == issued_cert and leaf_key.read_bytes() == issued_key,
                                "Helix changed the active leaf or private key")
                        require(account_key.read_bytes() == account_bytes,
                                "Helix changed the persistent account key")
                        require(interop.wait_served_identity(tls_port, root_cert, leaf_cert),
                                "Helix did not keep serving the exact Pebble leaf")
                        interop.check_armor_session(armor, root_cert, tls_port, issuer)
                        print(
                            f"PASS: Helix adoption {sequence}; same child group, one ARI read, "
                            "not-due worker check, exact leaf and account",
                            flush=True,
                        )

                    final_log = daemon_log.read_text(errors="replace")
                    require(final_log.count(ADVISORY_MARKER) == 1,
                            "daemon accepted an unexpected additional ARI advisory")
                    require(final_log.count(ADOPTION_MARKER) == 2,
                            "daemon did not complete exactly two Helix adoptions")
                    require(interop.pebble_ari_read_count(pebble_log) - baseline_reads == 1,
                            "daemon repeated the ARI renewalInfo GET during Helix")
                    interop.check_no_cert_id_in_log(
                        final_log, (cert_id,), "daemon logged an ACME CertID"
                    )
                    require(leaf_cert.read_bytes() == issued_cert and leaf_key.read_bytes() == issued_key,
                            "final Helix state changed the active leaf or private key")
                    require(account_key.read_bytes() == account_bytes,
                            "final Helix state changed the persistent account key")
            print("ALL CHECKS PASSED: two local Helix adoptions preserved cached ARI state", flush=True)
    finally:
        os.umask(old_umask)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--pebble", type=Path, help="Pebble executable path")
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    parser.add_argument("--issuer", choices=("ecdsa", "mldsa"), default="ecdsa")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("requires Linux")
    try:
        daemon = args.daemon.resolve()
        armor = args.armor.resolve()
        pebble_path = args.pebble.resolve() if args.pebble else shutil.which("pebble")
        ssl_path = str(Path(args.openssl).resolve()) if "/" in args.openssl else shutil.which(args.openssl)
        require(daemon.is_file() and os.access(daemon, os.X_OK), "daemon executable is unavailable")
        require(armor.is_file() and os.access(armor, os.X_OK), "Armor executable is unavailable")
        require(pebble_path is not None and Path(pebble_path).is_file() and os.access(pebble_path, os.X_OK),
                "Pebble executable is unavailable")
        require(ssl_path is not None and Path(ssl_path).is_file() and os.access(ssl_path, os.X_OK),
                "OpenSSL executable is unavailable")
        run_fixture(daemon, armor, Path(pebble_path).resolve(), str(ssl_path), args.issuer)
        return 0
    except KeyboardInterrupt:
        print("FAIL local ACME Helix fixture: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        detail = str(exc) if isinstance(exc, FixtureFailure) else type(exc).__name__
        print(f"FAIL local ACME Helix fixture: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
