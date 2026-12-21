#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise signer rollover on one supervisor-retained TLS listener.

Disposable independent issuers and durable records stay in a private
``.zig-cache`` fixture. A held ML-DSA-65 retry remains with signer A while
signer B accepts a connection queued on the same loopback listener. A second
trial reuses that socket, releases A's HRR, withdraws A at proof time, and
checks B before and after the refusal.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import sys
import tempfile

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_listener as retained
import armor_custody_service as service
import armor_custody_service_rollover as rollover
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require
SIGNED, FAILED = service.SIGNED, service.FAILED


def check_listener(listener: socket.socket, expected: tuple[object, ...], label: str) -> None:
    observed = retained.socket_identity(listener)
    require(observed == expected, f"{label}: retained listener identity, endpoint or flags changed")
    endpoint = observed[2]
    require(isinstance(endpoint, tuple) and endpoint[0] == "127.0.0.1" and
            isinstance(endpoint[1], int) and endpoint[1] > 0,
            f"{label}: retained listener is not a bound IPv4 loopback socket")
    status_flags = observed[3]
    require(isinstance(status_flags, int) and status_flags & os.O_NONBLOCK,
            f"{label}: retained listener lost its nonblocking status")


def require_pinned(signer: service.AdmissionControl, info, ordinal: int, label: str) -> None:
    require(signer.process.poll() is None and info[1].poll() is None,
            f"{label}: signer or held worker exited before its retry was released")
    require(signer.active == {ordinal} and signer.results == {},
            f"{label}: held retry no longer owns its original signer admission")


def finish_service_result(signer: service.AdmissionControl, expected: dict[int, int],
                          failed: bool, label: str) -> None:
    result = signer.result()
    require(result in expected.items(), f"{label}: signer returned an unexpected terminal result")
    require(signer.finish(failed=failed) == expected,
            f"{label}: signer terminal status map was not exact")


def references(args, work: Path, issuer: str):
    a_identities, a_first, a_revoked, b_identities, b_current = rollover.provision_pair(
        args, work, issuer,
    )
    a_proof = a_identities["mldsa65"]
    a_surviving_proof = a_identities["mldsa44"]
    b_proof = b_identities["mldsa65"]

    # Produce durable expectations independently of timed handoffs. The
    # withdrawn A mldsa65 leaf cannot install its revoked CRL, so the still
    # eligible A mldsa44 proof records that same issuer decision.
    a_original = strict.accept(
        args, a_proof, issuer, custody.state_directory(work, "reference-a-original"),
        a_first, bootstrap=True,
    )
    a_withdrawn = strict.accept(
        args, a_surviving_proof, issuer, custody.state_directory(work, "reference-a-withdrawn"),
        a_revoked, bootstrap=True,
    )
    b_record = strict.accept(
        args, b_proof, issuer, custody.state_directory(work, "reference-b-current"),
        b_current, bootstrap=True,
    )
    require(len({a_original, a_withdrawn, b_record}) == 3,
            "reference fixtures did not preserve independent issuer decisions")
    return (a_identities, a_first, a_revoked, b_identities, b_current,
            a_original, a_withdrawn, b_record)


def start_retained_worker(stack: ExitStack, args, signer: service.AdmissionControl,
                          identity, listener: socket.socket, expected: tuple[object, ...],
                          label: str):
    info = retained.start_worker(stack, args, signer, identity, listener)
    check_listener(listener, expected, f"{label} startup")
    return info


def accepted(info, listener: socket.socket, expected: tuple[object, ...], label: str) -> None:
    retained.wait_accepted(listener, info)
    check_listener(listener, expected, f"{label} accepted")


def initial_handoff(args, work: Path, listener: socket.socket,
                    identity: tuple[object, ...], a_identity, a_first,
                    b_identity, b_current, a_reference: bytes, b_reference: bytes) -> None:
    a_state = custody.state_directory(work, "initial-handoff-a-state")
    b_state = custody.state_directory(work, "initial-handoff-b-state")
    with ExitStack() as stack:
        check_listener(listener, identity, "initial handoff start")

        a_signer = stack.enter_context(service.AdmissionControl.start(
            args, a_identity, a_state, a_first, 1,
        ))
        b_signer = stack.enter_context(service.AdmissionControl.start(
            args, b_identity, b_state, b_current, 1,
        ))
        a_info = start_retained_worker(stack, args, a_signer, a_identity, listener,
                                       identity, "initial A")
        held_a = service.hold_worker(stack, args, a_info, a_identity, 0)
        accepted(a_info, listener, identity, "initial A")
        require_pinned(a_signer, a_info, 1, "initial A")

        queued_b = retained.queue_client(stack, args, listener, b_identity, retry=False)
        check_listener(listener, identity, "initial B queued")
        b_info = start_retained_worker(stack, args, b_signer, b_identity, listener,
                                       identity, "initial B")
        accepted(b_info, listener, identity, "initial B")
        retained.finish_client(queued_b, b_identity, b_info)
        check_listener(listener, identity, "initial B completed")
        require_pinned(a_signer, a_info, 1, "initial A while B completed")
        require(custody.record_bytes(a_state) == a_reference,
                "B handoff changed A's original independent issuer record")
        require(custody.record_bytes(b_state) == b_reference,
                "B handoff changed its independent issuer record")

        held_a[0].release()
        batch.finish_retry(held_a, a_identity, success=True)
        check_listener(listener, identity, "initial A completed")
        finish_service_result(a_signer, {1: SIGNED}, False, "initial A")
        finish_service_result(b_signer, {1: SIGNED}, False, "initial B")

    require(custody.record_bytes(a_state) == a_reference,
            "initial handoff changed A's final issuer record")
    require(custody.record_bytes(b_state) == b_reference,
            "initial handoff changed B's final issuer record")


def revoking_handoff(args, work: Path, listener: socket.socket,
                     identity: tuple[object, ...], a_identity, a_first, a_revoked,
                     b_identity, b_current, a_revoked_reference: bytes,
                     a_original_reference: bytes, b_reference: bytes) -> None:
    """Release A's HRR before withdrawal at proof time; keep B serving both sides."""
    a_state = custody.state_directory(work, "revoking-handoff-a-state")
    b_state = custody.state_directory(work, "revoking-handoff-b-state")
    with ExitStack() as stack:
        check_listener(listener, identity, "revoking handoff start")

        a_signer = stack.enter_context(service.AdmissionControl.start(
            args, a_identity, a_state, a_first, 1, refresh=a_revoked,
        ))
        b_signer = stack.enter_context(service.AdmissionControl.start(
            args, b_identity, b_state, b_current, 2,
        ))
        a_info = start_retained_worker(stack, args, a_signer, a_identity, listener,
                                       identity, "revoking A")
        held_a = service.hold_worker(stack, args, a_info, a_identity, 0)
        accepted(a_info, listener, identity, "revoking A")
        require_pinned(a_signer, a_info, 1, "revoking A")

        first_b_client = retained.queue_client(stack, args, listener, b_identity, retry=False)
        check_listener(listener, identity, "revoking B first client queued")
        first_b_info = start_retained_worker(stack, args, b_signer, b_identity, listener,
                                             identity, "revoking B during hold")
        accepted(first_b_info, listener, identity, "revoking B during hold")
        retained.finish_client(first_b_client, b_identity, first_b_info)
        check_listener(listener, identity, "revoking B first connection completed")
        require(b_signer.result() == (1, SIGNED),
                "B did not complete its first exact signed admission during A's hold")
        require_pinned(a_signer, a_info, 1, "revoking A while B completed")
        require(custody.record_bytes(a_state) == a_original_reference,
                "A record changed before the held retry reached its proof boundary")
        require(custody.record_bytes(b_state) == b_reference,
                "B first connection changed its independent issuer record")

        # The newer revoking CRL is applied only after the HRR relay releases
        # A's second ClientHello, at its proof boundary.
        held_a[0].release()
        batch.finish_retry(held_a, a_identity, success=False)
        check_listener(listener, identity, "revoking A completed")
        finish_service_result(a_signer, {1: FAILED}, True, "revoking A")
        # A's mldsa65 leaf is withdrawn, but its signer persists that CRL
        # decision before refusing the pending proof.
        require(custody.record_bytes(a_state) == a_revoked_reference,
                "A revocation did not persist its independent reference record")

        second_b_client = retained.queue_client(stack, args, listener, b_identity, retry=False)
        check_listener(listener, identity, "revoking B second client queued")
        second_b_info = start_retained_worker(stack, args, b_signer, b_identity, listener,
                                              identity, "revoking B after refusal")
        accepted(second_b_info, listener, identity, "revoking B after refusal")
        retained.finish_client(second_b_client, b_identity, second_b_info)
        check_listener(listener, identity, "revoking B second connection completed")
        require(b_signer.result() == (2, SIGNED),
                "B did not complete its second exact signed admission after A refusal")
        require(b_signer.finish(failed=False) == {1: SIGNED, 2: SIGNED},
                "B terminal statuses changed across A revocation")

    require(custody.record_bytes(a_state) == a_revoked_reference,
            "A revoking handoff lost its newest issuer decision")
    require(custody.record_bytes(b_state) == b_reference,
            "A revocation changed B's independent issuer record")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    (a_identities, a_first, a_revoked, b_identities, b_current,
     a_original, a_withdrawn, b_record) = references(args, work, issuer)
    a_proof = a_identities["mldsa65"]
    b_proof = b_identities["mldsa65"]

    with ExitStack() as stack:
        listener = retained.create_listener(stack)
        identity = retained.socket_identity(listener)
        initial_handoff(args, work, listener, identity, a_proof, a_first,
                        b_proof, b_current, a_original, b_record)
        check_listener(listener, identity, "listener between handoff trials")
        revoking_handoff(args, work, listener, identity, a_proof, a_first, a_revoked,
                         b_proof, b_current, a_withdrawn, a_original, b_record)
        check_listener(listener, identity, "listener after both handoff trials")
    print(f"PASS issuer={issuer} fixed_proof=mldsa65 retained_listener=true "
          "A_held_then_signed=true A_revoked_after_release=true "
          "B_during_and_after=true records_independent=true")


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
    with tempfile.TemporaryDirectory(prefix="custody-service-handoff-",
                                     dir=custody.cache_directory()) as temporary:
        for issuer in server.SCHEMES:
            exercise(args, Path(temporary) / issuer, issuer)
    print("PASS A/B signer rollover on one retained listener for all three issuer types")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service handoff acceptance ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
