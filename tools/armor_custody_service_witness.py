#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise live supervisor retention of local ML-DSA CRL records.

Disposable credentials, signer state and retained witness records stay below
.zig-cache. TLS connections use only loopback listeners.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import socket
import sys
import tempfile

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_listener as listener
import armor_custody_recovery as recovery
import armor_custody_service as service
from armor_custody_service_checkpoint import pending_record
from armor_custody_service_drain import check_store_owner
import armor_custody_service_storage as storage
import armor_custody_strict as strict
import armor_mldsa_server_interop as peer

require = custody.require
WITNESS_FAILURE = b"armor_custody_witness: failed\n"
ListSource = tuple[Path, int]


def spawn_witness(stack: ExitStack, args, issuer_der: Path, retained: Path, *, bootstrap=False):
    """Return the child and the only copy of the endpoint for the signer."""
    endpoint, channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    stack.enter_context(channel)
    with endpoint:
        operation = ("--bootstrap",) if bootstrap else ()
        command = custody.process_command(args.qemu, args.witness, endpoint.fileno(),
                                          issuer_der, *operation, retained)
        process = batch.child(stack, command, (endpoint.fileno(),))
    return process, channel


def witness_exit(process, *, success):
    require(process.wait(timeout=8) == (0 if success else 1) and
            process.stdout.read() == b"" and
            process.stderr.read() == (b"" if success else WITNESS_FAILURE),
            "unexpected issuer process exit or diagnostics")


def refuse_with_witness(args, identity, state: Path, source: ListSource, retained: Path,
                        issuer_der: Path, *, checkpoint: bytes | None = None,
                        bootstrap: bool = False) -> None:
    with ExitStack() as stack:
        witness, channel = spawn_witness(stack, args, issuer_der, retained)
        service.refuse_activation(
            args, identity, state, source, checkpoint=checkpoint, bootstrap=bootstrap,
            witness=channel,
        )
        witness_exit(witness, success=False)
    require(custody.record_bytes(retained) == custody.record_bytes(state),
            "refused activation left the local and retained issuer records different")


def supervised_echo(args, identity, state: Path, source: ListSource, retained: Path,
                    issuer_der: Path, expected: bytes, *, checkpoint: bytes | None = None) -> None:
    with ExitStack() as stack:
        witness, channel = spawn_witness(stack, args, issuer_der, retained)
        supervisor = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, source, 1, bootstrap=False, checkpoint=checkpoint,
            witness=channel,
        ))
        info = service.start_worker(stack, args, supervisor, identity)
        service.direct_echo(args, identity, info)
        require(supervisor.result() == (info[0], service.SIGNED),
                "eligible recovery admission did not produce one signed receipt")
        require(supervisor.finish(failed=False) == {info[0]: service.SIGNED},
                "eligible recovery supervisor result set was not exact")
        witness_exit(witness, success=True)
    require(custody.record_bytes(state) == expected and
            custody.record_bytes(retained) == expected,
            "eligible recovery changed the exact local or retained issuer record")


def interrupt_pending(args, work: Path, identity, issuer_der: Path,
                      retained: Path, baseline: bytes, pending: bytes,
                      source: ListSource) -> None:
    """Capture a live pending record, then stop both owners without a checkpoint."""
    state = custody.state_directory(work, "live-pending-primary")
    fifo = storage.make_fifo(work, "live-pending.crl")
    with ExitStack() as stack:
        witness, channel = spawn_witness(stack, args, issuer_der, retained, bootstrap=True)
        supervisor = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, source, 1, refresh=(fifo, source[1]),
            interval_ms=500, witness=channel,
        ))
        require(custody.record_bytes(state) == baseline and
                custody.record_bytes(retained) == baseline,
                "initial live witness did not retain the exact accepted record")
        writer = stack.enter_context(os.fdopen(storage.open_fifo_writer(fifo), "wb", buffering=0))
        require(custody.record_bytes(state) == pending and
                custody.record_bytes(retained) == pending,
                "blocked refresh did not persist and acknowledge the exact pending record")
        require(supervisor.process.poll() is None,
                "signer exited while its live CRL refresh was blocked")
        check_store_owner(state, busy=True)
        check_store_owner(retained, busy=True)

        supervisor.close()
        witness_exit(witness, success=False)
        writer.close()
        require(supervisor.process.returncode == -signal.SIGKILL,
                "forced interruption did not stop and reap the signer")
        check_store_owner(state, busy=False)
        check_store_owner(retained, busy=False)
        require(custody.record_bytes(state) == pending and
                custody.record_bytes(retained) == pending,
                "interruption changed a local or independently retained pending record")

    offline = work / "offline-primary"
    state.rename(offline)
    require(not state.exists() and custody.record_bytes(offline) == pending,
            "primary state was not removed after the interrupted service stopped")
    require(custody.record_bytes(retained) == pending,
            "surviving witness did not preserve the pending record after source loss")


def queued_replacement(args, work: Path, issuer_der: Path, retained: Path,
                       identities, newer: ListSource, revoked: ListSource, current: bytes,
                       revoked_record: bytes) -> None:
    retiring = identities["mldsa65"]
    eligible = identities["mldsa44"]
    backup = recovery.restored_state(work, "older-backup", current)
    require(current != revoked_record, "revoking fixture did not advance the issuer record")

    with ExitStack() as stack:
        listening_socket = listener.create_listener(stack)
        original_socket = listener.socket_identity(listening_socket)
        queued = listener.queue_client(stack, args, listening_socket, eligible)

        # Only the witness has the revocation. Neither the restored backup
        # nor the checkpoint nor the signed list supplies the new decision.
        refuse_with_witness(args, retiring, backup, newer, retained, issuer_der, checkpoint=current)
        require(custody.record_bytes(backup) == revoked_record,
                "the witness did not advance the stale backup before list verification")
        refuse_with_witness(args, retiring, backup, revoked, retained, issuer_der, checkpoint=current)
        require(custody.record_bytes(backup) == revoked_record and
                custody.record_bytes(retained) == revoked_record and
                listener.socket_identity(listening_socket) == original_socket and
                select.select([listening_socket], [], [], 0)[0] and
                queued.process.poll() is None,
                "revoked backup activation disturbed the retained record or queued client")

        with ExitStack() as service_stack:
            witness, channel = spawn_witness(service_stack, args, issuer_der, retained)
            supervisor = service_stack.enter_context(service.AdmissionControl.start(
                args, eligible, backup, revoked, 1, bootstrap=False,
                checkpoint=revoked_record, witness=channel,
            ))
            info = listener.start_worker(service_stack, args, supervisor, eligible, listening_socket)
            listener.wait_accepted(listening_socket, info)
            listener.finish_client(queued, eligible, info)
            require(supervisor.result() == (info[0], service.SIGNED),
                    "eligible replacement did not serve the original queued client")
            require(supervisor.finish(failed=False) == {info[0]: service.SIGNED},
                    "replacement signer result set was not exact")
            witness_exit(witness, success=True)

        require(listener.socket_identity(listening_socket) == original_socket and
                custody.record_bytes(backup) == revoked_record and
                custody.record_bytes(retained) == revoked_record,
                "queued replacement changed listener identity or issuer history")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    identities, first, newer, revoked = strict.provision(args.openssl, work, issuer)
    retiring = identities["mldsa65"]
    eligible = identities["mldsa44"]
    issuer_der = retiring.ca["der"]

    baseline_state = custody.state_directory(work, "baseline-reference")
    baseline = strict.accept(args, retiring, issuer, baseline_state, first, bootstrap=True)
    current_state = custody.state_directory(work, "newer-reference")
    current = strict.accept(args, eligible, issuer, current_state, newer, bootstrap=True)
    revoked_state = custody.state_directory(work, "revoked-reference")
    revoked_record = strict.accept(args, eligible, issuer, revoked_state, revoked, bootstrap=True)
    require(len({baseline, current, revoked_record}) == 3,
            "reference CRLs did not create distinct exact issuer records")

    retained = custody.state_directory(work, "supervisor-retained")
    pending = pending_record(baseline)
    interrupt_pending(args, work, retiring, issuer_der, retained, baseline, pending, first)

    # Only the witness knows the pending decision. Supply an older accepted
    # checkpoint so that ignoring the witness would let this startup succeed.
    fresh = custody.state_directory(work, "fresh-recovery")
    refuse_with_witness(args, retiring, fresh, first, retained, issuer_der,
                        checkpoint=baseline, bootstrap=True)
    require(custody.record_bytes(fresh) == pending and
            custody.record_bytes(retained) == pending,
            "stale fresh recovery did not retain the exact pending checkpoint")

    supervised_echo(args, eligible, fresh, newer, retained, issuer_der, current,
                    checkpoint=pending)

    # Record a verified revocation before rejecting the retiring leaf. Both
    # stores must keep the new record even though no admission is announced.
    refuse_with_witness(args, retiring, fresh, revoked, retained, issuer_der,
                        checkpoint=current)
    require(custody.record_bytes(fresh) == revoked_record and
            custody.record_bytes(retained) == revoked_record,
            "revoked activation did not update both exact issuer records")

    queued_replacement(args, work, issuer_der, retained, identities, newer, revoked,
                       current, revoked_record)
    print(f"PASS issuer={issuer} pending_retained_live=true both_locks=true "
          "source_loss_recovery=true revoked_backup_preserved=true queued_echo=true", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor", "witness"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    require(args.witness.is_file() and os.access(args.witness, os.X_OK),
            "issuer witness executable is unavailable")
    with tempfile.TemporaryDirectory(prefix="custody-service-witness-",
                                     dir=custody.cache_directory()) as temporary:
        for issuer in peer.SCHEMES:
            exercise(args, Path(temporary) / issuer, issuer)
    print("PASS all three ML-DSA issuers with live retained pending and revoking records",
          flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service witness ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
