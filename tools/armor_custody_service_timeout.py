#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise absolute CRL refresh deadlines against private loopback workers."""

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
import armor_custody_service_lifecycle as lifecycle
import armor_custody_service_storage as storage
import armor_custody_strict as strict

require = custody.require
ISSUER = "mldsa65"
REFRESH_TIMEOUT_MS = 1500
FAILURE_MIN_MS = 1200
FAILURE_MAX_MS = 3000


def wait_for_record(state: Path, expected: bytes, *, timeout: float = 4.0) -> float:
    """Return when the exact pending record is visible, with a bounded wait."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            current = custody.record_bytes(state)
        except custody.HarnessFailure:
            current = None
        if current == expected:
            return time.monotonic()
        remaining = deadline - time.monotonic()
        require(remaining > 0, "refresh pending record did not appear")
        time.sleep(min(0.01, remaining))


def require_timeout(started: float, ended: float, label: str) -> int:
    elapsed_ms = int((ended - started) * 1000)
    require(FAILURE_MIN_MS <= elapsed_ms <= FAILURE_MAX_MS,
            f"{label} did not expire near the configured refresh deadline")
    return elapsed_ms


def expired_without_writer(args, work: Path, identity, first, second,
                           baseline, accepted, pending) -> None:
    """A real HRR proof must time out even though nobody opens the FIFO writer."""
    state = custody.state_directory(work, "timeout-no-writer")
    fifo = storage.make_fifo(work, "timeout-no-writer.der")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(fifo, first[1]),
            refresh_timeout_ms=REFRESH_TIMEOUT_MS,
        ))
        require(custody.record_bytes(state) == baseline, "startup changed its valid CRL record")

        info = service.start_worker(stack, args, signer, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        held[0].release()
        pending_at = wait_for_record(state, pending)
        require(custody.record_bytes(state) == pending,
                "no-writer refresh did not retain the pending CRL minimum")
        ordinal, status = signer.result(timeout=4)
        elapsed_ms = require_timeout(pending_at, time.monotonic(), "no-writer refresh")
        require((ordinal, status) == (info[0], service.FAILED),
                "no-writer refresh did not fail its real HRR proof")
        batch.finish_retry(held, identity, success=False)
        outcomes = signer.finish(failed=True)
        require(outcomes == {info[0]: service.FAILED},
                "no-writer service returned an unexpected worker outcome")

    require(custody.record_bytes(state) == pending,
            "no-writer timeout changed the pending issuer minimum")
    strict.refuse_restart(args, identity, state, first, pending)
    require(strict.accept(args, identity, ISSUER, state, second) == accepted,
            "newer CRL did not recover after no-writer timeout")
    print(f"PASS no_writer hrr=1 failed_ms={elapsed_ms} auth_flight=none", flush=True)


def expired_without_eof(args, work: Path, identity, first, second, baseline, accepted, pending) -> None:
    """Full valid bytes are insufficient until EOF arrives before the deadline."""
    state = custody.state_directory(work, "timeout-no-eof")
    fifo = storage.make_fifo(work, "timeout-no-eof.der")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(fifo, first[1]),
            refresh_timeout_ms=REFRESH_TIMEOUT_MS,
        ))
        require(custody.record_bytes(state) == baseline, "startup changed its valid CRL record")

        info = service.start_worker(stack, args, signer, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        held[0].release()
        pending_at = wait_for_record(state, pending)
        require(custody.record_bytes(state) == pending,
                "refresh did not persist its pending minimum before input")

        data = second[0].read_bytes()
        require(len(data) > 1, "provisioned signed CRL is too short to split")
        with os.fdopen(storage.open_fifo_writer(fifo, timeout=1.0), "wb", buffering=0) as writer:
            send_at = pending_at + 0.75
            time.sleep(max(0.0, send_at - time.monotonic()))
            cut = max(1, len(data) // 2)
            storage.write_all(writer.fileno(), data[:cut])
            first_at = time.monotonic()
            storage.write_all(writer.fileno(), data[cut:])
            second_at = time.monotonic()
            require(650 <= (first_at - pending_at) * 1000 <= 1100 and
                    second_at - pending_at < 1.25,
                    "split list input did not arrive near pending +750 ms")
            storage.assert_no_result(signer,
                                     "signer accepted a complete list before seeing EOF")
            require(info[1].poll() is None,
                    "TLS worker completed while the refresh writer remained open")
            result_deadline = pending_at + 2.05
            remaining = result_deadline - time.monotonic()
            require(remaining > 0, "no-EOF test missed its absolute observation window")
            ordinal, status = signer.result(timeout=remaining)
            finished_at = time.monotonic()
            elapsed_ms = int((finished_at - pending_at) * 1000)
            require(FAILURE_MIN_MS <= elapsed_ms <= 2050,
                    "no-EOF refresh did not fail by the absolute deadline observation bound")
            require((ordinal, status) == (info[0], service.FAILED),
                    "no-EOF refresh did not fail its real HRR proof")
            batch.finish_retry(held, identity, success=False)

        outcomes = signer.finish(failed=True)
        require(outcomes == {info[0]: service.FAILED},
                "no-EOF service returned an unexpected worker outcome")

    require(custody.record_bytes(state) == pending,
            "no-EOF timeout changed the pending issuer minimum")
    strict.refuse_restart(args, identity, state, first, pending)
    require(strict.accept(args, identity, ISSUER, state, second) == accepted,
            "a newer CRL did not recover the timed-out issuer state")
    print(f"PASS no_eof full_list=1 failed_ms={elapsed_ms} stale_restart=refused recovery=accepted",
          flush=True)


def periodic_cancel_while_blocked(args, work: Path, identity, first, second,
                                  baseline, accepted, pending) -> None:
    """Cancellation stays prompt while an idle periodic read waits for EOF."""
    state = custody.state_directory(work, "periodic-cancel")
    fifo = storage.make_fifo(work, "periodic-cancel.der")
    interval_ms = 300
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(fifo, first[1]),
            interval_ms=interval_ms, refresh_timeout_ms=REFRESH_TIMEOUT_MS,
        ))
        require(custody.record_bytes(state) == baseline, "periodic service changed its initial record")
        pending_at = wait_for_record(state, pending, timeout=5.0)

        with os.fdopen(storage.open_fifo_writer(fifo, timeout=1.0), "wb", buffering=0):
            peer = lifecycle.pin(stack, signer, 1)
            require(signer.process.poll() is None and time.monotonic() - pending_at < 1.25,
                    "periodic signer stopped before cancellation of the blocked reader")
            cancel_started = time.monotonic()
            lifecycle.cancel(signer, peer, 1)
            cancel_ms = int((time.monotonic() - cancel_started) * 1000)
            require(cancel_ms <= 1000,
                    "worker cancellation waited behind the periodic CRL read")
            outcomes = signer.finish(failed=False, refresh_failed=True, timeout=4)
            elapsed_ms = require_timeout(pending_at, time.monotonic(), "periodic refresh")
            require(outcomes == {1: service.CANCELLED},
                    "periodic refresh changed the exact cancelled worker result")

    require(custody.record_bytes(state) == pending,
            "periodic timeout changed the pending issuer minimum")
    strict.refuse_restart(args, identity, state, first, pending)
    require(strict.accept(args, identity, ISSUER, state, second) == accepted,
            "newer CRL did not recover after periodic timeout")
    print(f"PASS periodic_idle cancel_ms={cancel_ms} refresh_ms={elapsed_ms} "
          "failed_summary=false refresh_failed=true recovery=accepted", flush=True)


def positive_fifo_chunks(args, work: Path, identity, first, second, baseline, accepted, pending) -> None:
    """A chunked FIFO list with EOF in time allows a verified real TLS retry."""
    state = custody.state_directory(work, "positive-chunks")
    fifo = storage.make_fifo(work, "positive-chunks.der")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(fifo, first[1]),
            refresh_timeout_ms=REFRESH_TIMEOUT_MS,
        ))
        require(custody.record_bytes(state) == baseline, "chunked control changed its initial record")
        info = service.start_worker(stack, args, signer, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        held[0].release()
        wait_for_record(state, pending)
        require(custody.record_bytes(state) == pending,
                "chunked refresh did not persist its pending minimum before input")
        with os.fdopen(storage.open_fifo_writer(fifo, timeout=1.0), "wb", buffering=0) as writer:
            data = second[0].read_bytes()
            cut = max(1, len(data) // 2)
            storage.write_all(writer.fileno(), data[:cut])
            time.sleep(0.04)
            storage.write_all(writer.fileno(), data[cut:])
            storage.assert_no_result(signer,
                                     "chunked list completed before its writer supplied EOF")
        batch.finish_retry(held, identity, success=True)
        require(signer.result(timeout=4) == (info[0], service.SIGNED),
                "on-time chunked CRL did not sign the real HRR retry")
        outcomes = signer.finish(failed=False)
        require(outcomes == {info[0]: service.SIGNED},
                "chunked control returned an unexpected worker outcome")
    require(custody.record_bytes(state) == accepted,
            "chunked FIFO did not install the accepted issuer record")
    print("PASS fifo_chunks hrr=1 tls=verified record=accepted", flush=True)


def positive_regular_file(args, work: Path, identity, first, second, baseline, accepted) -> None:
    """An ordinary file reaches EOF and allows a verified real TLS retry."""
    state = custody.state_directory(work, "positive-file")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=second,
            refresh_timeout_ms=REFRESH_TIMEOUT_MS,
        ))
        require(custody.record_bytes(state) == baseline, "file control changed its initial record")
        info = service.start_worker(stack, args, signer, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        held[0].release()
        batch.finish_retry(held, identity, success=True)
        require(signer.result(timeout=4) == (info[0], service.SIGNED),
                "regular-file CRL did not sign the real HRR retry")
        outcomes = signer.finish(failed=False)
        require(outcomes == {info[0]: service.SIGNED},
                "regular-file control returned an unexpected worker outcome")
    require(custody.record_bytes(state) == accepted,
            "regular-file refresh did not install the accepted issuer record")
    print("PASS regular_file hrr=1 tls=verified record=accepted", flush=True)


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

    with tempfile.TemporaryDirectory(prefix="custody-service-timeout-",
                                     dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        identities, first, second, _ = strict.provision(args.openssl, work, ISSUER)
        identity = identities[ISSUER]
        baseline, accepted, pending = storage.references(args, work, identity, first, second)
        expired_without_writer(args, work, identity, first, second,
                               baseline, accepted, pending)
        expired_without_eof(args, work, identity, first, second, baseline, accepted, pending)
        periodic_cancel_while_blocked(args, work, identity, first, second,
                                      baseline, accepted, pending)
        positive_fifo_chunks(args, work, identity, first, second, baseline, accepted, pending)
        positive_regular_file(args, work, identity, first, second, baseline, accepted)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service timeout ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
