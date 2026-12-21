#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check bounded shutdown of a service blocked on its local CRL FIFO.

Disposable ML-DSA identities and issuer state stay under .zig-cache. The only
network listener and TLS client are loopback fixtures.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import fcntl
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

import armor_custody_interop as custody
import armor_custody_listener as listener
import armor_custody_service as service
import armor_custody_service_lifecycle as lifecycle
import armor_custody_service_storage as storage
import armor_custody_strict as strict

require = custody.require
ISSUER = "mldsa65"
STALL_DRAIN_MS = 500
POSITIVE_DRAIN_MS = 2_000


def control_eof(signer: service.AdmissionControl, label: str) -> float:
    """Require the service to close its result channel after the final receipt."""
    signer.control.settimeout(3)
    packet = signer.control.recv(9)
    require(packet == b"", label)
    require(signer.process.poll() is None, "signer exited before its drain interval")
    return time.monotonic()


def open_pending(signer: service.AdmissionControl, fifo: Path, state: Path,
                 pending: bytes, stack: ExitStack):
    """Keep a real FIFO writer open after the periodic update is durably pending."""
    writer = stack.enter_context(os.fdopen(storage.open_fifo_writer(fifo), "wb", buffering=0))
    require(custody.record_bytes(state) == pending,
            "periodic refresh did not persist the exact pending decision before reading")
    require(signer.process.poll() is None, "pending refresh stopped the signer unexpectedly")
    return writer


def cancel_final(signer: service.AdmissionControl, stack: ExitStack) -> None:
    peer = lifecycle.pin(stack, signer, 1)
    lifecycle.cancel(signer, peer, 1)
    require(signer.results == {1: service.CANCELLED} and not signer.active,
            "final cancellation did not return exactly CANCELLED")


def expect_epipe(writer, data: bytes) -> None:
    try:
        os.write(writer.fileno(), data)
    except OSError as exc:
        require(exc.errno == errno.EPIPE, "late FIFO write failed for a reason other than EPIPE")
    else:
        raise custody.HarnessFailure("late FIFO writer still had a reader after signer death")


def check_store_owner(state: Path, *, busy: bool) -> None:
    directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            require(busy, "issuer store remained locked after signer exit")
        else:
            require(not busy, "issuer store was released before the reader drained")
    finally:
        os.close(directory)


def forced_stall(args, work: Path, retiring, replacement, first, withdrawn,
                 baseline: bytes, pending: bytes, latest: bytes) -> int:
    state = custody.state_directory(work, "forced-drain")
    fifo = storage.make_fifo(work, "forced-drain.crl")

    # Keep one supervisor-owned listener across signer loss and replacement.
    with ExitStack() as stack:
        retained = listener.create_listener(stack)
        socket_before = listener.socket_identity(retained)
        with service.AdmissionControl.start(
            args, retiring, state, first, 1,
            refresh=(fifo, first[1]), interval_ms=500,
        ) as signer:
            require(custody.record_bytes(state) == baseline,
                    "forced-drain service changed its initial issuer record")
            writer = open_pending(signer, fifo, state, pending, stack)
            # Keep the same client queued across the final cancellation,
            # forced stop, reaping and two refused launches.
            client = listener.queue_client(stack, args, retained, replacement, retry=True)
            cancel_final(signer, stack)
            eof_at = control_eof(signer, "signer did not close control after CANCELLED")
            check_store_owner(state, busy=True)

            try:
                signer.finish(failed=False, drain_timeout_ms=STALL_DRAIN_MS)
            except service.DrainTimeout:
                grace_ms = int((time.monotonic() - eof_at) * 1000)
            else:
                raise custody.HarnessFailure("stalled issuer refresh drained without its bounded kill")

            require(499 <= grace_ms <= 3_000,
                    "forced shutdown did not honor its configured drain grace")
            require(signer.process.returncode == -signal.SIGKILL,
                    "drain timeout did not SIGKILL and reap the stalled signer")
            require(signer.results == {1: service.CANCELLED},
                    "forced shutdown changed the exact cancellation result")
            expect_epipe(writer, withdrawn[0].read_bytes())
            check_store_owner(state, busy=False)
            require(custody.record_bytes(state) == pending,
                    "late write or forced shutdown changed pending issuer history")

        require(custody.record_bytes(state) == pending,
                "signer cleanup changed the pending issuer record")

        # A pending decision cannot be bypassed by replaying the old CRL,
        # either with no checkpoint or with the previously accepted record.
        strict.refuse_restart(args, retiring, state, first, pending)
        strict.refuse_restart(args, retiring, state, first, pending, checkpoint=baseline)
        require(custody.record_bytes(state) == pending,
                "old-list restart refusal changed the pending decision")

        require(client.process.poll() is None, "queued client exited before signer replacement")
        with service.AdmissionControl.start(
            args, replacement, state, withdrawn, 1, bootstrap=False,
        ) as recovered:
            info = listener.start_worker(stack, args, recovered, replacement, retained)
            listener.wait_accepted(retained, info)
            listener.finish_client(client, replacement, info)
            require(recovered.result() == (info[0], service.SIGNED),
                    "fresh replacement did not return one signed TLS admission")
            outcomes = recovered.finish(failed=False)
            require(outcomes == {1: service.SIGNED},
                    "fresh replacement result set was not exact")

        require(listener.socket_identity(retained) == socket_before,
                "replacement changed the retained loopback listener")
        require(custody.record_bytes(state) == latest,
                "fresh replacement did not match the independent accepted reference")

    return grace_ms


def successful_grace(args, work: Path, identity, first, second,
                     baseline: bytes, pending: bytes, accepted: bytes) -> None:
    state = custody.state_directory(work, "successful-drain")
    fifo = storage.make_fifo(work, "successful-drain.crl")
    with ExitStack() as stack:
        with service.AdmissionControl.start(
            args, identity, state, first, 1,
            refresh=(fifo, first[1]), interval_ms=500,
        ) as signer:
            require(custody.record_bytes(state) == baseline,
                    "successful-drain service changed its initial issuer record")
            writer = open_pending(signer, fifo, state, pending, stack)
            cancel_final(signer, stack)
            eof_at = control_eof(signer, "signer did not close control after CANCELLED")
            with ThreadPoolExecutor(max_workers=1) as executor:
                update = executor.submit(supply_during_grace, writer, second[0].read_bytes(), eof_at)
                outcomes = signer.finish(failed=False, drain_timeout_ms=POSITIVE_DRAIN_MS)
                supplied_ms = update.result(timeout=3)
            require(50 <= supplied_ms < 1_000,
                    "current CRL was not supplied during the observed drain grace")
            require(outcomes == {1: service.CANCELLED},
                    "successful finite drain changed the cancellation result")
            require(signer.process.returncode == 0,
                    "accepted update did not let the signer drain normally")
    require(custody.record_bytes(state) == accepted,
            "successful drain did not retain the independently accepted issuer record")
    print(f"PASS drain case=grace_update eof_to_write_ms={supplied_ms} "
          "cancelled=1 exit=0 record=accepted", flush=True)


def supply_during_grace(writer, data: bytes, eof_at: float) -> int:
    """Release one valid update after EOF while finish waits for normal drain."""
    time.sleep(0.05)
    storage.write_all(writer.fileno(), data)
    writer.close()
    return int((time.monotonic() - eof_at) * 1000)


def empty_writer(args, work: Path, identity, first, baseline: bytes, pending: bytes) -> None:
    state = custody.state_directory(work, "empty-drain")
    fifo = storage.make_fifo(work, "empty-drain.crl")
    with ExitStack() as stack:
        with service.AdmissionControl.start(
            args, identity, state, first, 1,
            refresh=(fifo, first[1]), interval_ms=500,
        ) as signer:
            require(custody.record_bytes(state) == baseline,
                    "empty-writer service changed its initial issuer record")
            writer = open_pending(signer, fifo, state, pending, stack)
            cancel_final(signer, stack)
            control_eof(signer, "signer did not close control after CANCELLED")
            writer.close()
            outcomes = signer.finish(failed=False, refresh_failed=True,
                                     drain_timeout_ms=STALL_DRAIN_MS)
            require(outcomes == {1: service.CANCELLED},
                    "empty refresh changed the exact cancellation result")
            require(signer.process.returncode == 1,
                    "ordinary empty refresh was killed or reported a clean service exit")
    require(custody.record_bytes(state) == pending,
            "empty refresh changed the durable pending issuer decision")
    print("PASS drain case=empty_refresh cancelled=1 forced_kill=false pending=true", flush=True)


def exercise(args, work: Path) -> None:
    work.mkdir(mode=0o700)
    identities, first, second, withdrawn = strict.provision(args.openssl, work, ISSUER)
    retiring = identities[ISSUER]
    replacement = identities["mldsa44"]

    baseline, accepted, pending = storage.references(args, work, retiring, first, second)
    replacement_reference = custody.state_directory(work, "reference-newer-replacement")
    latest = strict.accept(
        args, replacement, ISSUER, replacement_reference, withdrawn,
        bootstrap=True, peer="openssl",
    )
    require(latest != pending and latest != baseline,
            "independent newer replacement reference did not advance issuer state")

    grace_ms = forced_stall(args, work, retiring, replacement, first, withdrawn,
                            baseline, pending, latest)
    successful_grace(args, work, retiring, first, second, baseline, pending, accepted)
    empty_writer(args, work, retiring, first, baseline, pending)
    print(f"PASS drain case=forced grace_ms={grace_ms} sigkill=true epipe=true "
          "old_restart_refusals=2 replacement_tls=verified record=accepted", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="custody-service-drain-",
                                     dir=custody.cache_directory()) as tmp:
        exercise(args, Path(tmp) / ISSUER)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service drain ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
