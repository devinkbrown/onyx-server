#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise isolated issuer rollover while ML-DSA TLS retries remain pinned.

Disposable issuer material and durable records stay in a private .zig-cache
fixture. Both signer services and all TLS peers use local socket custody.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_recovery as recovery
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require
SIGNED, FAILED = service.SIGNED, service.FAILED


def provision_pair(args, work: Path, issuer: str):
    """Create unrelated authorities using the same ML-DSA issuer algorithm."""
    a_dir = work / "issuer-a"
    b_dir = work / "issuer-b"
    a_dir.mkdir(mode=0o700)
    b_dir.mkdir(mode=0o700)
    a_identities, a_first, _, a_revoked = strict.provision(args.openssl, a_dir, issuer)
    b_identities, _, b_current, _ = strict.provision(args.openssl, b_dir, issuer)
    require(b_current[1] > a_first[1], "B must use a newer list than A's original record")
    require(a_identities[issuer].ca["der"].read_bytes() !=
            b_identities[issuer].ca["der"].read_bytes(),
            "independent issuers reused the same DER")
    require(all(a_identities[scheme].leaf.read_bytes() != b_identities[scheme].leaf.read_bytes()
                for scheme in server.SCHEMES),
            "independent issuers reused a same-algorithm leaf")
    return a_identities, a_first, a_revoked, b_identities, b_current


def echo_fresh(args, stack: ExitStack, signer: service.AdmissionControl, identity) -> int:
    info = service.start_worker(stack, args, signer, identity)
    service.direct_echo(args, identity, info)
    require(signer.result() == (info[0], SIGNED),
            "fresh echo did not return its exact signed ordinal")
    return info[0]


def initial_overlap(args, work: Path, a_identity, a_first,
                    b_identity, b_current, a_reference: bytes, b_reference: bytes) -> None:
    """Keep one A HRR pinned while B admits traffic, then continue B traffic."""
    a_state = custody.state_directory(work, "initial-a-state")
    b_state = custody.state_directory(work, "initial-b-state")
    with ExitStack() as stack:
        a_signer = stack.enter_context(service.AdmissionControl.start(
            args, a_identity, a_state, a_first, 1,
        ))
        b_signer = stack.enter_context(service.AdmissionControl.start(
            args, b_identity, b_state, b_current, 3,
        ))
        a_info = service.start_worker(stack, args, a_signer, a_identity)
        held_a = service.hold_worker(stack, args, a_info, a_identity, 0)

        require(echo_fresh(args, stack, b_signer, b_identity) == 1,
                "B did not admit its first worker while A was pinned")
        held_a[0].release()
        batch.finish_retry(held_a, a_identity, success=True)
        require(a_signer.result() == (1, SIGNED),
                "pinned A retry did not retain its original signed ordinal")

        require(echo_fresh(args, stack, b_signer, b_identity) == 2,
                "B second fresh admission was not ordinal two")
        require(echo_fresh(args, stack, b_signer, b_identity) == 3,
                "B third fresh admission was not ordinal three")
        require(a_signer.finish(failed=False) == {1: SIGNED},
                "initial A ordinal outcomes were not exact")
        require(b_signer.finish(failed=False) == {1: SIGNED, 2: SIGNED, 3: SIGNED},
                "initial B ordinal outcomes were not exact")
    require(custody.record_bytes(a_state) == a_reference,
            "initial A overlap changed its independent issuer record")
    require(custody.record_bytes(b_state) == b_reference,
            "initial A overlap changed B's independent issuer record")


def revoke_overlap(args, work: Path, a_identity, a_first, a_revoked,
                   b_identity, b_current, a_revoked_reference: bytes,
                   b_reference: bytes) -> tuple[Path, Path]:
    """Withdraw A at proof time after releasing its retry while B continues serving."""
    a_state = custody.state_directory(work, "revoking-a-state")
    b_state = custody.state_directory(work, "revoking-b-state")
    with ExitStack() as stack:
        a_signer = stack.enter_context(service.AdmissionControl.start(
            args, a_identity, a_state, a_first, 2, refresh=a_revoked,
        ))
        b_signer = stack.enter_context(service.AdmissionControl.start(
            args, b_identity, b_state, b_current, 3,
        ))
        held_info = service.start_worker(stack, args, a_signer, a_identity)
        held_a = service.hold_worker(stack, args, held_info, a_identity, 0)

        require(echo_fresh(args, stack, b_signer, b_identity) == 1,
                "B did not complete an echo during A's held retry")
        held_a[0].release()
        batch.finish_retry(held_a, a_identity, success=False)
        require(a_signer.result() == (1, FAILED),
                "revoked pinned A retry did not fail at ordinal one")
        require(custody.record_bytes(a_state) == a_revoked_reference,
                "A revocation did not persist its independent reference record")

        require(echo_fresh(args, stack, b_signer, b_identity) == 2,
                "B did not continue with a fresh echo after A's revocation")
        late_a = service.start_worker(stack, args, a_signer, a_identity)
        service.no_authentication_flight(args, a_identity, late_a)
        require(a_signer.result() == (2, FAILED),
                "new A attempt did not fail at ordinal two without authentication")
        require(echo_fresh(args, stack, b_signer, b_identity) == 3,
                "B did not complete its final fresh echo during A refusal")

        require(a_signer.finish(failed=True) == {1: FAILED, 2: FAILED},
                "revoking A ordinal outcomes were not exact")
        require(b_signer.finish(failed=False) == {1: SIGNED, 2: SIGNED, 3: SIGNED},
                "B ordinal outcomes changed during A revocation")
    require(custody.record_bytes(a_state) == a_revoked_reference,
            "revoking A service lost the newest issuer record")
    require(custody.record_bytes(b_state) == b_reference,
            "A revocation changed B's independent issuer record")
    return a_state, b_state


def reopen_with_alternate(args, state: Path, source, identity) -> None:
    """Reopen an existing issuer store without bootstrap and verify a fresh echo."""
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, source, 1, bootstrap=False,
        ))
        require(echo_fresh(args, stack, signer, identity) == 1,
                "alternate identity did not use the reopened issuer state")
        require(signer.finish(failed=False) == {1: SIGNED},
                "reopened service ordinal outcome was not exact")


def recovery_and_refusals(args, work: Path, issuer: str,
                          a_identities, a_first, a_revoked, a_original_reference: bytes,
                          a_revoked_reference: bytes, a_state: Path,
                          b_identities, b_current, b_reference: bytes, b_state: Path) -> None:
    a_alternate = a_identities["mldsa44"]
    a_retiring = a_identities["mldsa65"]
    b_alternate = b_identities["mldsa44"]

    # Current A and B lists recover through their own existing issuer records.
    reopen_with_alternate(args, a_state, a_revoked, a_alternate)
    reopen_with_alternate(args, b_state, b_current, b_alternate)
    require(custody.record_bytes(a_state) == a_revoked_reference and
            custody.record_bytes(b_state) == b_reference,
            "bootstrap-free alternate restart changed an issuer record")

    strict.refuse_restart(args, a_retiring, a_state, a_revoked, a_revoked_reference)
    strict.refuse_restart(args, a_alternate, a_state, a_first, a_revoked_reference)

    # The same B leaf and newer B list just succeeded. An older, unrelated
    # A record must still be refused as either an issuer store or a checkpoint.
    foreign_b_state = recovery.restored_state(work, "a-record-restored-as-b", a_original_reference)
    strict.refuse_restart(args, b_alternate, foreign_b_state, b_current, a_original_reference)
    strict.refuse_restart(args, b_alternate, b_state, b_current, b_reference,
                          checkpoint=a_original_reference)
    require(custody.record_bytes(b_state) == b_reference,
            "foreign A record changed B's local issuer record")

    # A retained older A record cannot authorize its stale list when paired
    # with the newer revocation checkpoint; the current list recovers it.
    older_a_state = recovery.restored_state(work, "a-restored-older-record", a_original_reference)
    strict.refuse_restart(args, a_alternate, older_a_state, a_first, a_revoked_reference,
                          checkpoint=a_revoked_reference)
    require(custody.record_bytes(older_a_state) == a_revoked_reference,
            "stale A refusal did not reconcile the newer checkpoint")
    require(strict.accept(args, a_alternate, issuer, older_a_state, a_revoked) == a_revoked_reference,
            "current A list did not recover the older restored state")
    require(custody.record_bytes(b_state) == b_reference,
            "A checkpoint recovery changed B's issuer record")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    a_identities, a_first, a_revoked, b_identities, b_current = provision_pair(args, work, issuer)
    a_proof = a_identities["mldsa65"]
    b_proof = b_identities["mldsa65"]
    a_alternate = a_identities["mldsa44"]

    # Produce every expected durable record independently before the service
    # overlaps so timed handshakes never define their own expected bytes.
    a_original_reference = strict.accept(
        args, a_proof, issuer, custody.state_directory(work, "a-original-reference"),
        a_first, bootstrap=True,
    )
    a_revoked_reference = strict.accept(
        args, a_alternate, issuer, custody.state_directory(work, "a-revoked-reference"),
        a_revoked, bootstrap=True,
    )
    b_reference = strict.accept(
        args, b_proof, issuer, custody.state_directory(work, "b-reference"),
        b_current, bootstrap=True,
    )
    require(len({a_original_reference, a_revoked_reference, b_reference}) == 3,
            "independent issuer fixtures did not produce distinct records")

    initial_overlap(args, work, a_proof, a_first, b_proof, b_current,
                    a_original_reference, b_reference)
    a_state, b_state = revoke_overlap(
        args, work, a_proof, a_first, a_revoked, b_proof, b_current,
        a_revoked_reference, b_reference,
    )
    recovery_and_refusals(
        args, work, issuer, a_identities, a_first, a_revoked,
        a_original_reference, a_revoked_reference, a_state,
        b_identities, b_current, b_reference, b_state,
    )
    print(f"PASS issuer={issuer} separate_authorities=true pinned_rollover=true "
          "A_revoked_ordinals=2 B_overlap_ordinals=6 restart_A_B=true "
          "foreign_record_refused=true newer_B_list=true stale_A_recovered=true")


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
    with tempfile.TemporaryDirectory(prefix="custody-service-rollover-",
                                     dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)
    print("PASS all three ML-DSA issuer types with isolated concurrent rollover")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service rollover acceptance ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
