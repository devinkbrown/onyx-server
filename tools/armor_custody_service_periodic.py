#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise periodic loopback signer CRL updates and terminal recovery.

The supervisor atomically replaces a private fixed CRL path. Disposable
credentials and state stay under .zig-cache; TLS peers use loopback workers.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require
INTERVAL_MS = 3_000


def atomic_replace(destination: Path, source: Path) -> None:
    """Install a complete public CRL atomically in the watch directory."""
    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(prefix=".crl-update-", dir=destination.parent,
                                         delete=False) as temporary:
            temporary_name = temporary.name
            os.fchmod(temporary.fileno(), 0o600)
            temporary.write(source.read_bytes())
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, destination)
        temporary_name = None
        directory_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


def wait_record(state: Path, predicate, timeout: float, label: str) -> bytes:
    """Poll the durable record to a fixed deadline without relying on a sleep."""
    deadline = time.monotonic() + timeout
    while True:
        record = custody.record_bytes(state)
        if predicate(record):
            return record
        left = deadline - time.monotonic()
        require(left > 0, label)
        time.sleep(min(0.05, left))


def proof_then_idle_withdrawal(args, work: Path, issuer: str, retiring, replacement,
                               first, second, withdrawn, renewed_record: bytes,
                               withdrawn_record: bytes) -> None:
    state = custody.state_directory(work, f"proof-withdraw-{issuer}")
    fixed = work / f"proof-refresh-{issuer}.crl"
    atomic_replace(fixed, second[0])
    with ExitStack() as stack:
        launched = time.monotonic()
        with service.AdmissionControl.start(
            args, retiring, state, first, 3,
            refresh=(fixed, first[1]), interval_ms=INTERVAL_MS,
        ) as supervisor:
            original = custody.record_bytes(state)
            first_info = service.start_worker(stack, args, supervisor, retiring)
            strict.strict_armor(args, first_info[2], retiring, issuer, True)
            first_receipt = f"{server.pass_line(retiring.scheme, True, 'A', 0)}\n".encode("ascii")
            service.check_worker(first_info[1], first_info[3], status=0, receipt=first_receipt)
            require(supervisor.result() == (first_info[0], service.SIGNED),
                    "first proof did not return one signed admission")
            require(custody.record_bytes(state) == renewed_record,
                    "proof-triggered refresh was not durable at receipt")
            require((time.monotonic() - launched) * 1000 < INTERVAL_MS,
                    "first refresh was not proof-triggered before its idle interval")
            require(original != renewed_record, "proof-triggered update did not change issuer state")

            held_info = service.start_worker(stack, args, supervisor, retiring)
            held = service.hold_worker(stack, args, held_info, retiring, 0)
            atomic_replace(fixed, withdrawn[0])
            saved = wait_record(state, lambda record: record == withdrawn_record,
                                2 * INTERVAL_MS / 1000 + 2,
                                "idle revocation was not durably installed during the held retry")
            require(saved == withdrawn_record and held[1].poll() is None and held[2].poll() is None,
                    "held retry ended before the idle revocation completed")

            held[0].release()
            batch.finish_retry(held, retiring, success=False)
            require(supervisor.result() == (held_info[0], service.FAILED),
                    "withdrawn pinned handshake did not fail exactly")

            late_info = service.start_worker(stack, args, supervisor, retiring)
            service.no_authentication_flight(args, retiring, late_info)
            require(supervisor.result() == (late_info[0], service.FAILED),
                    "fresh retired-leaf handshake was not refused")
            outcomes = supervisor.finish(failed=True)
            require(outcomes == {first_info[0]: service.SIGNED,
                                 held_info[0]: service.FAILED,
                                 late_info[0]: service.FAILED},
                    "proof/withdrawal service result set was not exact")
    require(custody.record_bytes(state) == withdrawn_record,
            "withdrawal service did not retain the newest issuer decision")
    strict.refuse_restart(args, retiring, state, withdrawn, withdrawn_record)
    require(strict.accept(args, replacement, issuer, state, withdrawn) == withdrawn_record,
            "eligible replacement did not recover the withdrawn issuer state")


def idle_updates_then_stale(args, work: Path, issuer: str, identity,
                            first, second, withdrawn, original_record: bytes,
                            renewed_record: bytes, withdrawn_record: bytes) -> None:
    state = custody.state_directory(work, f"idle-stale-{issuer}")
    fixed = work / f"idle-refresh-{issuer}.crl"
    atomic_replace(fixed, second[0])
    with ExitStack() as stack:
        with service.AdmissionControl.start(
            args, identity, state, first, 2,
            refresh=(fixed, first[1]), interval_ms=INTERVAL_MS,
        ) as supervisor:
            require(supervisor.next_ordinal == 1 and not supervisor.active,
                    "idle update fixture admitted TLS work early")
            require(wait_record(state, lambda record: record == renewed_record,
                                2 * INTERVAL_MS / 1000 + 2,
                                "first idle CRL update did not install") == renewed_record,
                    "first idle update differed from its independent reference")
            require(supervisor.next_ordinal == 1 and not supervisor.active and not supervisor.results,
                    "idle update fixture admitted work before its stale refresh")
            # The fixed file remains at the same CRL number. The next periodic
            # acquisition must persist pending state and latch refusal.
            pending = wait_record(
                state,
                lambda record: record not in (original_record, renewed_record, withdrawn_record),
                2 * INTERVAL_MS / 1000 + 2,
                "same-number idle update did not persist a pending issuer decision",
            )
            require(pending != renewed_record,
                    "stale same-number refresh left a ready issuer record")

            # Keep the stale file in place until a proof has been refused.
            first_bad = service.start_worker(stack, args, supervisor, identity)
            service.no_authentication_flight(args, identity, first_bad)
            require(supervisor.result() == (first_bad[0], service.FAILED),
                    "same-number idle refresh did not refuse its first worker")
            require(custody.record_bytes(state) == pending,
                    "same-number refusal changed the pending issuer record")

            atomic_replace(fixed, withdrawn[0])
            # Allow a full further timer interval with a valid newer list.
            # The failed signer must leave the pending decision untouched.
            time.sleep(INTERVAL_MS / 1000 + 0.25)
            require(custody.record_bytes(state) == pending, "timer retried a failed acquisition")
            late = service.start_worker(stack, args, supervisor, identity)
            service.no_authentication_flight(args, identity, late)
            require(supervisor.result() == (late[0], service.FAILED),
                    "late valid CRL rescued a terminal failed refresh")
            outcomes = supervisor.finish(failed=True)
            require(outcomes == {first_bad[0]: service.FAILED, late[0]: service.FAILED},
                    "terminal service result set was not exact")
    require(custody.record_bytes(state) == pending,
            "late list changed the pending state of a failed refresh")
    strict.refuse_restart(args, identity, state, second, pending)
    require(strict.accept(args, identity, issuer, state, withdrawn) == withdrawn_record,
            "restart did not require and accept the strictly newer CRL")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    identities, first, second, withdrawn = strict.provision(args.openssl, work, issuer)
    retiring = identities["mldsa65"]
    replacement = identities["mldsa44"]

    original_reference = custody.state_directory(work, f"original-reference-{issuer}")
    original_record = strict.accept(args, retiring, issuer, original_reference,
                                    first, bootstrap=True)
    renewed_reference = custody.state_directory(work, f"renewed-reference-{issuer}")
    renewed_record = strict.accept(args, retiring, issuer, renewed_reference,
                                   first, bootstrap=True, refresh=second)
    withdrawn_reference = custody.state_directory(work, f"withdrawn-reference-{issuer}")
    withdrawn_record = strict.accept(args, replacement, issuer, withdrawn_reference,
                                     withdrawn, bootstrap=True)
    require(len({original_record, renewed_record, withdrawn_record}) == 3,
            "fixture CRLs did not produce three independent issuer decisions")

    proof_then_idle_withdrawal(args, work, issuer, retiring, replacement,
                               first, second, withdrawn, renewed_record, withdrawn_record)
    idle_updates_then_stale(args, work, issuer, replacement,
                            first, second, withdrawn, original_record,
                            renewed_record, withdrawn_record)
    print(f"PASS issuer={issuer} interval_ms={INTERVAL_MS} proof_refresh=true "
          "idle_withdrawal=true idle_stale_terminal=true qualified_restart=true")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(prefix="custody-service-periodic-",
                                     dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)
    print("PASS all three ML-DSA issuer types with proof-triggered and periodic CRL updates")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service periodic acceptance ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
