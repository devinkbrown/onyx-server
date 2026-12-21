#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise independent supervisor retention of local ML-DSA CRL records.

Disposable credentials, signer state and retained checkpoints stay under
.zig-cache. TLS connections use only local loopback listeners.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

import armor_custody_interop as custody
import armor_custody_listener as listener
import armor_custody_recovery as recovery
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mldsa_server_interop as peer

require = custody.require
CHECKPOINT_SIZE = service.CHECKPOINT_SIZE
CHECKPOINT_FAILURE = b"armor_custody_checkpoint: failed\n"
ListSource = tuple[Path, int]


def run_checkpoint(args, *argv: object, expected: bytes | None = None,
                   failed: bool = False) -> bytes:
    """Run the local checkpoint utility and enforce its complete byte contract."""
    command = custody.process_command(args.qemu, args.checkpoint, *argv)
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise custody.HarnessFailure("checkpoint utility exceeded its fixed bound") from None

    if failed:
        require(result.returncode == 1 and result.stdout == b"" and
                result.stderr == CHECKPOINT_FAILURE,
                "checkpoint utility failure receipt was not exact")
        return b""

    require(result.returncode == 0 and result.stderr == b"" and
            len(result.stdout) == CHECKPOINT_SIZE,
            "checkpoint utility success receipt was not exact")
    if expected is not None:
        require(type(expected) is bytes and len(expected) == CHECKPOINT_SIZE and
                result.stdout == expected,
                "checkpoint utility returned different retained bytes")
    return result.stdout


def read_checkpoint(args, issuer_der: Path, retained: Path,
                    expected: bytes | None = None) -> bytes:
    return run_checkpoint(args, "--read", issuer_der, retained, expected=expected)


def capture_checkpoint(args, issuer_der: Path, source: Path, retained: Path,
                       expected: bytes | None = None, *, bootstrap: bool = False) -> bytes:
    operation = ("--bootstrap",) if bootstrap else ()
    return run_checkpoint(args, *operation, issuer_der, source, retained, expected=expected)


def pending_record(record: bytes) -> bytes:
    require(len(record) == CHECKPOINT_SIZE and record[:6] == b"AMCF\x01\x01",
            "reference record was not a verified ready AMCF v1 state")
    body = record[:5] + b"\x03" + record[6:-32]
    return body + hashlib.sha256(body).digest()


def check_invalid_capture_inputs(args, work: Path, issuer_der: Path,
                                 source: Path, retained: Path, expected: bytes) -> None:
    """Reject bad and absent inputs without changing source or retained bytes."""
    foreign_dir = custody.state_directory(work, "foreign-issuer-fixture")
    foreign, _, _, _ = strict.provision(args.openssl, foreign_dir, "mldsa65")
    foreign_der = foreign["mldsa44"].ca["der"]
    source_before = custody.record_bytes(source)
    retained_before = read_checkpoint(args, issuer_der, retained, expected)
    run_checkpoint(args, foreign_der, source, retained, failed=True)
    require(custody.record_bytes(source) == source_before and
            read_checkpoint(args, issuer_der, retained) == retained_before,
            "wrong-issuer refusal changed a source or retained record")

    corrupt = expected[:-1] + bytes((expected[-1] ^ 1,))
    corrupt_state = recovery.restored_state(work, "corrupt-source", corrupt)
    corrupt_before = custody.record_bytes(corrupt_state)
    run_checkpoint(args, issuer_der, corrupt_state, retained, failed=True)
    require(custody.record_bytes(corrupt_state) == corrupt_before and
            read_checkpoint(args, issuer_der, retained) == retained_before,
            "corrupt-source refusal changed a source or retained record")

    missing_source = work / "missing-source"
    require(not missing_source.exists(), "missing source fixture unexpectedly exists")
    run_checkpoint(args, issuer_der, missing_source, retained, failed=True)
    require(not missing_source.exists() and
            read_checkpoint(args, issuer_der, retained) == retained_before,
            "missing-source refusal changed retained state")

    missing_retained = work / "missing-retained"
    require(not missing_retained.exists(), "missing retained fixture unexpectedly exists")
    run_checkpoint(args, "--read", issuer_der, missing_retained, failed=True)
    require(not missing_retained.exists(), "missing retained read created state")


def supervised_echo(args, identity, state: Path, source: ListSource, expected: bytes,
                    *, checkpoint: bytes | None = None, bootstrap: bool = False) -> None:
    with ExitStack() as stack:
        supervisor = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, source, 1, bootstrap=bootstrap, checkpoint=checkpoint,
        ))
        info = service.start_worker(stack, args, supervisor, identity)
        service.direct_echo(args, identity, info)
        require(supervisor.result() == (info[0], service.SIGNED),
                "eligible recovery admission did not produce one signed receipt")
        require(supervisor.finish(failed=False) == {info[0]: service.SIGNED},
                "eligible recovery supervisor result set was not exact")
    require(custody.record_bytes(state) == expected,
            "eligible recovery changed the expected issuer record")


def higher_minimum(args, work: Path, identity, second, withdrawn,
                   baseline: bytes, latest: bytes) -> None:
    """Keep a raised minimum even when startup has never seen a signed list."""
    issuer = identity.ca["der"]
    floor_only = custody.state_directory(work, "minimum-only")
    retained = custody.state_directory(work, "minimum-retained")
    backup = recovery.restored_state(work, "minimum-backup", baseline)
    missing = (work / "unpublished.crl", withdrawn[1])
    service.refuse_activation(args, identity, floor_only, missing, bootstrap=True)

    # Compare the whole AMCF v1 record to the expected public metadata. A
    # raised minimum cannot claim that a snapshot has already been verified.
    number = withdrawn[1].to_bytes(20, "big")
    body = b"AMCF\x01\x00" + number + hashlib.sha256(issuer.read_bytes()).digest() + bytes(68)
    unverified = body + hashlib.sha256(body).digest()
    require(custody.record_bytes(floor_only) == unverified,
            "startup did not retain exactly the requested minimum")
    capture_checkpoint(args, issuer, floor_only, retained, unverified, bootstrap=True)

    # Reconcile an older *verified* snapshot into the retained store. Keep
    # both the snapshot and the higher minimum demanded by the failed start.
    body = baseline[:6] + number + baseline[26:-32]
    merged = body + hashlib.sha256(body).digest()
    capture_checkpoint(args, issuer, backup, retained, merged)
    require(custody.record_bytes(backup) == baseline, "retention mutated the source backup")
    checkpoint = read_checkpoint(args, issuer, retained, merged)
    service.refuse_activation(args, identity, backup, second, checkpoint=checkpoint)
    require(custody.record_bytes(backup) == merged,
            "a list below the independent minimum changed the verified snapshot")
    capture_checkpoint(args, issuer, backup, retained, merged)
    supervised_echo(args, identity, backup, withdrawn, latest, checkpoint=checkpoint)
    capture_checkpoint(args, issuer, backup, retained, latest)


def recover_fresh_and_backup(args, work: Path, identity, first: ListSource,
                              newer: ListSource, old: bytes, current: bytes,
                              checkpoint: bytes) -> tuple[Path, Path]:
    """Recover an empty directory and an older backup using a newer list."""
    fresh = custody.state_directory(work, "fresh-recovery")
    require(not (fresh / custody.STATE_RECORD).exists(),
            "fresh recovery fixture already contains a record")
    service.refuse_activation(args, identity, fresh, first, checkpoint=checkpoint,
                              bootstrap=True)
    require(custody.record_bytes(fresh) == checkpoint,
            "fresh recovery refusal did not preserve the pending checkpoint")
    supervised_echo(args, identity, fresh, newer, current,
                    checkpoint=checkpoint, bootstrap=False)

    backup = recovery.restored_state(work, "older-backup", old)
    service.refuse_activation(args, identity, backup, first, checkpoint=checkpoint)
    require(custody.record_bytes(backup) == checkpoint,
            "older backup did not reconcile to the retained pending checkpoint")
    supervised_echo(args, identity, backup, newer, current,
                    checkpoint=checkpoint, bootstrap=False)
    return fresh, backup


def retain_revocation_and_serve_queued_client(args, work: Path, issuer_der: Path,
                                               retained: Path, old_state: Path,
                                               current_state: Path, retiring, eligible,
                                               revoked: ListSource,
                                               current: bytes, revoked_record: bytes) -> None:
    """Retain a refusal-time revocation and serve the queued client by replacement."""
    # The CRL is newer and valid, so its revocation must be durable before the
    # retiring credential is rejected during service activation.
    service.refuse_activation(args, retiring, current_state, revoked,
                              checkpoint=current, bootstrap=False)
    require(custody.record_bytes(current_state) == revoked_record,
            "revoking activation refusal did not persist the accepted update")

    captured = capture_checkpoint(args, issuer_der, current_state, retained,
                                  revoked_record, bootstrap=False)
    require(captured == revoked_record and
            read_checkpoint(args, issuer_der, retained) == revoked_record,
            "supervisor failed to replace its checkpoint with the revoking update")

    stale_record = custody.record_bytes(old_state)
    require(stale_record != revoked_record, "stale-source fixture was not older")
    capture_checkpoint(args, issuer_der, old_state, retained, revoked_record)
    require(custody.record_bytes(old_state) == stale_record and
            read_checkpoint(args, issuer_der, retained) == revoked_record,
            "stale source regressed the retained revocation")

    # Losing the original source state must not lose the independently held
    # revocation that a corrected service will use to start.
    current_state.rename(work / "offline-source")
    require(not current_state.exists(), "source-loss fixture still exists")
    restored = read_checkpoint(args, issuer_der, retained, revoked_record)

    final_state = custody.state_directory(work, "replacement-service-state")
    with ExitStack() as stack:
        listening_socket = listener.create_listener(stack)
        original_socket = listener.socket_identity(listening_socket)
        queued = listener.queue_client(stack, args, listening_socket, eligible)

        service.refuse_activation(args, retiring, final_state, revoked,
                                  checkpoint=restored, bootstrap=True)
        require(custody.record_bytes(final_state) == revoked_record and
                listener.socket_identity(listening_socket) == original_socket and
                select.select([listening_socket], [], [], 0)[0] and
                queued.process.poll() is None,
                "refused retiring credential disturbed the retained listener queue")

        with service.AdmissionControl.start(
            args, eligible, final_state, revoked, 1, bootstrap=False,
            checkpoint=restored,
        ) as supervisor:
            info = listener.start_worker(stack, args, supervisor, eligible, listening_socket)
            listener.wait_accepted(listening_socket, info)
            listener.finish_client(queued, eligible, info)
            require(supervisor.result() == (info[0], service.SIGNED),
                    "replacement credential did not serve the queued client")
            require(supervisor.finish(failed=False) == {info[0]: service.SIGNED},
                    "replacement signer result set was not exact")

        require(listener.socket_identity(listening_socket) == original_socket and
                not select.select([listening_socket], [], [], 0)[0] and
                custody.record_bytes(final_state) == revoked_record,
                "queued replacement changed listener identity or retained issuer state")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    identities, first, newer, revoked = strict.provision(args.openssl, work, issuer)
    retiring = identities["mldsa65"]
    eligible = identities["mldsa44"]
    old_state = custody.state_directory(work, "old-reference")
    old = strict.accept(args, retiring, issuer, old_state, first, bootstrap=True)
    current_state = custody.state_directory(work, "newer-reference")
    current = strict.accept(args, eligible, issuer, current_state, newer, bootstrap=True)
    revoked_reference = custody.state_directory(work, "revoked-reference")
    revoked_record = strict.accept(args, eligible, issuer, revoked_reference,
                                   revoked, bootstrap=True)
    require(len({old, current, revoked_record}) == 3,
            "reference lists did not create distinct issuer records")

    retained = custody.state_directory(work, "supervisor-checkpoint")
    pending_state = custody.state_directory(work, "pending-reference")
    require(strict.accept(args, retiring, issuer, pending_state, first,
                          bootstrap=True) == old,
            "pending fixture did not start from the old reference")
    missing = (work / "missing-refresh.crl", first[1])
    require(not missing[0].exists(), "missing-refresh fixture unexpectedly exists")
    pending = pending_record(old)
    with ExitStack() as stack:
        supervisor = stack.enter_context(service.AdmissionControl.start(
            args, retiring, pending_state, first, 2, bootstrap=False, refresh=missing,
        ))
        info = service.start_worker(stack, args, supervisor, retiring)
        service.no_authentication_flight(args, retiring, info)
        require(supervisor.result() == (info[0], service.FAILED),
                "missing refresh did not fail a supervised TLS admission")
        require(custody.record_bytes(pending_state) == pending,
                "failed refresh did not leave exactly the expected pending state")
        state_before = custody.record_bytes(pending_state)
        run_checkpoint(args, "--bootstrap", retiring.ca["der"], pending_state,
                       retained, failed=True)
        require(custody.record_bytes(pending_state) == state_before and
                not any(retained.iterdir()),
                "checkpoint tool acquired a busy source or changed retained state")

        later = service.start_worker(stack, args, supervisor, retiring)
        service.no_authentication_flight(args, retiring, later)
        require(supervisor.result() == (later[0], service.FAILED),
                "failed refresh did not refuse later work")
        require(supervisor.finish(failed=True) == {
            info[0]: service.FAILED, later[0]: service.FAILED,
        }, "pending service terminal results were not exact")

    require(custody.record_bytes(pending_state) == pending,
            "stopped failed-refresh signer changed pending bytes")
    capture_checkpoint(args, retiring.ca["der"], pending_state, retained,
                       pending, bootstrap=True)
    pending = read_checkpoint(args, retiring.ca["der"], retained, pending)

    check_invalid_capture_inputs(args, work, retiring.ca["der"], old_state,
                                 retained, pending)
    _, recovered = recover_fresh_and_backup(args, work, eligible, first, newer, old, current, pending)
    capture_checkpoint(args, retiring.ca["der"], recovered, retained, current)
    current = read_checkpoint(args, retiring.ca["der"], retained, current)
    retain_revocation_and_serve_queued_client(
        args, work, retiring.ca["der"], retained, old_state, recovered,
        retiring, eligible, revoked, current, revoked_record,
    )
    higher_minimum(args, work, eligible, newer, revoked, old, revoked_record)
    print(f"PASS issuer={issuer} raised_minimum=true stopped_pending=true fresh_backup_recovery=true "
          "accepted_revocation_retained=true stale_source_preserved=true "
          "source_loss_read=true queued_replacement_echo=true", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor", "checkpoint"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    require(args.checkpoint.is_file() and os.access(args.checkpoint, os.X_OK),
            "checkpoint utility executable is unavailable")
    with tempfile.TemporaryDirectory(prefix="custody-service-checkpoint-",
                                     dir=custody.cache_directory()) as temporary:
        for issuer in peer.SCHEMES:
            exercise(args, Path(temporary) / issuer, issuer)
    print("PASS all three ML-DSA issuers with retained pending and revoking checkpoints",
          flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service checkpoint ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
