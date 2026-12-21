#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check finite-service drain, CRL refresh, signer loss and restart recovery.

Disposable ML-DSA material and durable CRL state stay in a private directory
under .zig-cache. Every TLS peer connects only to a 127.0.0.1 worker.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_service_lifecycle as lifecycle
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require


def held_workers(args, stack: ExitStack, supervisor: service.AdmissionControl, identity, count: int):
    workers = [service.start_worker(stack, args, supervisor, identity) for _ in range(count)]
    held = [service.hold_worker(stack, args, info, identity, index)
            for index, info in enumerate(workers)]
    require(all(item[0].receipt is not None for item in held),
            "shutdown case did not reach a genuine held retry")
    require(supervisor.process.poll() is None, "signer exited while retry workers were held")
    return workers, held


def finish_held(supervisor: service.AdmissionControl, held, identity, ordinals) -> None:
    for item in reversed(held):
        item[0].release()
    for item in reversed(held):
        batch.finish_retry(item, identity, success=True)
    results = [supervisor.result() for _ in held]
    require(set(results) == {(ordinal, service.SIGNED) for ordinal in ordinals},
            "drained workers did not return exact signed results")


def recover_with_admit(args, identity, issuer: str, state: Path, source,
                       expected_record: bytes) -> None:
    """A new supervisor must accept a fresh verified connection and keep state."""
    with ExitStack() as stack:
        with service.AdmissionControl.start(args, identity, state, source, 1,
                                            bootstrap=False) as supervisor:
            info = service.start_worker(stack, args, supervisor, identity)
            strict.strict_armor(args, info[2], identity, issuer, False)
            receipt = f"{server.pass_line(identity.scheme, False, 'A', 0)}\n".encode("ascii")
            service.check_worker(info[1], info[3], status=0, receipt=receipt)
            require(supervisor.result() == (info[0], service.SIGNED),
                    "restarted supervisor did not sign the fresh session")
            result = supervisor.finish(failed=False)
            require(result == {info[0]: service.SIGNED},
                    "restarted supervisor result set was not exact")
    require(custody.record_bytes(state) == expected_record,
            "restart changed the latest durable issuer decision")


def graceful_drain(args, work: Path, identity, issuer: str, first, original_record: bytes) -> None:
    state = custody.state_directory(work, "drain-state")
    with ExitStack() as stack:
        with service.AdmissionControl.start(args, identity, state, first, 3) as supervisor:
            workers, held = held_workers(args, stack, supervisor, identity, 3)
            require(supervisor.next_ordinal == 4 and len(supervisor.active) == 3,
                    "finite service was not fully admitted before drain")
            try:
                supervisor.admit()
            except custody.HarnessFailure:
                pass
            else:
                raise custody.HarnessFailure("finite service accepted work past its requested count")

            # Half-close supervisor admission while real pinned TLS work is
            # still held. The result direction remains available for draining.
            supervisor.control.shutdown(socket.SHUT_WR)
            finish_held(supervisor, held, identity, [item[0] for item in workers])
            results = supervisor.finish(failed=False)
            require(set(results) == {1, 2, 3} and supervisor.process.poll() == 0,
                    "finite service did not shut down cleanly after draining held workers")
    require(custody.record_bytes(state) == original_record,
            "graceful shutdown changed the initial durable issuer decision")
    recover_with_admit(args, identity, issuer, state, first, original_record)


def refreshed_drain(args, work: Path, identity, issuer: str, first, second,
                    renewed_record: bytes) -> None:
    state = custody.state_directory(work, "refresh-state")
    with ExitStack() as stack:
        with service.AdmissionControl.start(args, identity, state, first, 3,
                                            refresh=second) as supervisor:
            workers, held = held_workers(args, stack, supervisor, identity, 3)
            # Release one genuine retry to make the shared newer-list refresh
            # durable while two selected handshakes remain pending.
            held[0][0].release()
            batch.finish_retry(held[0], identity, success=True)
            require(supervisor.result() == (workers[0][0], service.SIGNED),
                    "refreshing worker result was not exact")
            require(custody.record_bytes(state) == renewed_record,
                    "successful refresh did not persist the newer issuer state")
            require(all(item[1].poll() is None for item in held[1:]),
                    "a worker waiting across refresh exited early")

            supervisor.control.shutdown(socket.SHUT_WR)
            finish_held(supervisor, held[1:], identity, [item[0] for item in workers[1:]])
            outcomes = supervisor.finish(failed=False)
            require(set(outcomes) == {1, 2, 3} and all(v == service.SIGNED for v in outcomes.values()),
                    "refreshed service did not drain every worker")
    require(custody.record_bytes(state) == renewed_record,
            "shutdown after refresh changed the newer durable issuer decision")
    recover_with_admit(args, identity, issuer, state, second, renewed_record)


def abrupt_loss(args, work: Path, identity, issuer: str, first,
                original_record: bytes) -> None:
    state = custody.state_directory(work, "lost-state")
    with ExitStack() as stack:
        with service.AdmissionControl.start(args, identity, state, first, 3) as supervisor:
            workers, held = held_workers(args, stack, supervisor, identity, 3)
            before = custody.record_bytes(state)
            require(before == original_record, "live-pin baseline issuer history was unexpected")

            supervisor.process.kill()
            try:
                status = supervisor.process.wait(timeout=3)
            except Exception:
                raise custody.HarnessFailure("killed signer did not stop within its bound") from None
            signer_out = supervisor.process.stdout.read() if supervisor.process.stdout is not None else b""
            signer_err = supervisor.process.stderr.read() if supervisor.process.stderr is not None else b""
            require(status == -signal.SIGKILL and signer_out == b"" and signer_err == b"",
                    "abrupt signer loss emitted a receipt or diagnostic")
            supervisor.control.settimeout(2)
            trailing, ancillary, flags, _ = supervisor.control.recvmsg(9, 0)
            require(not trailing and not ancillary and
                    not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)),
                    "lost in-flight worker received a supervisor result")

            # Deliver the genuine HRR, then prove each orphaned attempt fails
            # without Certificate, CertificateVerify, Finished or a PASS line.
            for item in reversed(held):
                item[0].release()
            for item in reversed(held):
                batch.finish_retry(item, identity, success=False)
            require(not supervisor.results,
                    "abruptly lost workers produced an outcome after signer exit")

    require(custody.record_bytes(state) == before,
            "abrupt signer loss changed durable issuer history")
    recover_with_admit(args, identity, issuer, state, first, original_record)


def admission_limit(args, work: Path, identity, issuer: str, first, second, renewed_record: bytes) -> None:
    """Use every ordinal, refresh on the final pair and restart on the newer list."""
    state = custody.state_directory(work, "limit-state")
    limit = service.MAX_SERVICE_WORKERS
    with service.AdmissionControl.start(args, identity, state, first, limit, refresh=second) as signer:
        for start in range(1, limit - 1, signer.capacity):
            with ExitStack() as stack:
                ordinals = range(start, min(start + signer.capacity, limit - 1))
                peers = [lifecycle.pin(stack, signer, ordinal) for ordinal in ordinals]
                for ordinal, peer in zip(ordinals, peers, strict=True):
                    lifecycle.cancel(signer, peer, ordinal)
        with ExitStack() as stack:
            lifecycle.tls_connection(stack, args, identity, signer, limit - 1)
            lifecycle.tls_connection(stack, args, identity, signer, limit)
        results = signer.finish(failed=False)
        require(len(results) == limit and not signer.active, "incomplete admission history at limit")
    require(custody.record_bytes(state) == renewed_record, "lost issuer refresh at admission limit")
    recover_with_admit(args, identity, issuer, state, second, renewed_record)
    print(f"PASS admissions={limit} cancelled={limit - 2} final_tls=2 restarted_tls=1 record=renewed")


def exercise(args, work: Path) -> None:
    work.mkdir(mode=0o700)
    issuer = "mldsa65"
    identities, first, second, _ = strict.provision(args.openssl, work, issuer)
    identity = identities[issuer]

    original_reference = custody.state_directory(work, "original-reference")
    original_record = strict.accept(args, identity, issuer, original_reference, first, bootstrap=True)
    renewed_reference = custody.state_directory(work, "renewed-reference")
    renewed_record = strict.accept(args, identity, issuer, renewed_reference,
                                   first, bootstrap=True, refresh=second)
    require(original_record != renewed_record, "newer CRL did not change the issuer record")

    if args.at_limit:
        admission_limit(args, work, identity, issuer, first, second, renewed_record)
    graceful_drain(args, work, identity, issuer, first, original_record)
    refreshed_drain(args, work, identity, issuer, first, second, renewed_record)
    abrupt_loss(args, work, identity, issuer, first, original_record)
    print("PASS issuer=mldsa65 held_drain=3 refreshed_drain=3 restarts=3 "
          "abrupt_live_pins=3 lost_receipts=0 fresh_sessions=3 durable_recovery=true")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    parser.add_argument("--at-limit", action="store_true",
                        help="also exercise 65,535 admissions and a fresh service restart")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(prefix="custody-service-restart-",
                                     dir=custody.cache_directory()) as tmp:
        exercise(args, Path(tmp) / "mldsa65")
    print("PASS service drain, CRL refresh, abrupt live-pin loss and --admit recovery")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service restart ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
