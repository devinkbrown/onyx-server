#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check explicit signer recovery from retained ML-DSA CRL checkpoints.

Use only local test builds. Disposable credentials and state live below the
repository's private .zig-cache directory, and TLS traffic stays on loopback.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import sys
import tempfile

import armor_custody_interop as custody
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require
ListSource = tuple[Path, int]
STATE_RECORD = custody.STATE_RECORD


def restored_state(work: Path, name: str, record: bytes) -> Path:
    state = custody.state_directory(work, name)
    path = state / STATE_RECORD
    path.write_bytes(record)
    path.chmod(0o600)
    require(custody.record_bytes(state) == record, "restored CRL record changed bytes")
    return state


def refuse_missing_store(
    args,
    identity,
    state: Path,
    source: ListSource,
    checkpoint: bytes,
    *, bootstrap: bool = False,
) -> None:
    """An invalid restore request cannot create a state record."""
    record = state / STATE_RECORD
    require(not record.exists(), "fresh recovery fixture already has a record")
    with strict.pair(args, identity, state, source, bootstrap=bootstrap, checkpoint=checkpoint) as (signer, tls):
        result = custody.finish_pair(signer, tls, b"")
        custody.check_refusal_receipts(
            result,
            work=state.parent,
            seed_values=(identity.key, identity.key[22:]),
        )
        require(result[:2] == (1, 1), "missing store did not fail before listening")
    require(not record.exists(), "checkpoint implicitly created a CRL record")


def exercise(args, work: Path, issuer: str) -> tuple[int, int]:
    work.mkdir(mode=0o700)
    identities, first, second, revoked = strict.provision(args.openssl, work, issuer)
    alternate = identities["mldsa44"]
    retiring = identities["mldsa65"]
    accepted = refused = 0

    def directory(name):
        return custody.state_directory(work, name)

    def accept(state, source, *, identity=alternate, **options):
        nonlocal accepted
        result = strict.accept(args, identity, issuer, state, source, **options)
        accepted += 1
        return result

    def refuse(state, source, expected, *, identity=alternate, **options):
        nonlocal refused
        strict.refuse_restart(args, identity, state, source, expected, **options)
        refused += 1

    # Each checkpoint comes from a stopped worker. Compare whole records
    # against independent successful loads, including the verified list hash.
    old_state = directory("old")
    old = accept(old_state, first, bootstrap=True)
    current = accept(directory("current"), second, bootstrap=True)
    latest = accept(directory("latest"), revoked, bootstrap=True)
    require(len({old, current, latest}) == 3, "expected three issuer decisions")

    # A retained checkpoint alone cannot initialize a missing store. With
    # explicit recovery the floor survives even an unavailable first CRL.
    fresh = directory("fresh")
    refuse_missing_store(args, alternate, fresh, revoked, latest)
    refused += 1
    missing = (work / "unavailable.crl", first[1])
    refuse(fresh, missing, latest, bootstrap=True, checkpoint=latest)
    refuse(fresh, second, latest)
    refuse(fresh, revoked, latest, identity=retiring)
    require(accept(fresh, revoked) == latest, "replacement lost the recovered record")
    require(accept(directory("direct"), revoked, bootstrap=True, checkpoint=latest) == latest,
            "direct recovery changed the checkpoint")

    # Bootstrap is create-only. A stale checkpoint cannot lower a newer
    # local minimum or authorize an older list.
    refuse(fresh, revoked, latest, bootstrap=True, checkpoint=old)
    refuse(fresh, first, latest, checkpoint=old)
    require(accept(fresh, revoked, checkpoint=old) == latest, "old checkpoint changed the floor")

    backup = restored_state(work, "backup", old)
    refuse(backup, first, latest, checkpoint=latest)
    require(accept(backup, revoked) == latest, "backup lost the retained checkpoint")

    # The failed refresh retains the same minimum. Only the pending flag
    # distinguishes the required new decision from a normal restart.
    pending = strict.refuse_refresh(args, alternate, old_state, first, missing)
    refused += 1
    # AMCF v1 has a one-byte status after the five-byte header. A verified
    # snapshot has bit 0 set, and bit 1 requests a strictly newer list.
    require(len(old) == 158 and old[:6] == b"AMCF\x01\x01", "unexpected reference record")
    expected = old[:5] + b"\x03" + old[6:-32]
    require(pending == expected + hashlib.sha256(expected).digest(),
            "missing refresh changed more than the pending flag and checksum")
    restored = directory("pending")
    refuse(restored, first, pending, bootstrap=True, checkpoint=pending)
    refuse(restored, first, pending, checkpoint=old)
    require(accept(restored, second) == current, "newer list failed to resolve pending refresh")

    # A different CA with the same algorithm and subject is still a
    # different authority. Reject invalid inputs before any record write.
    other, _, _, other_crl = strict.provision(args.openssl, directory("other"), issuer)
    foreign = accept(directory("foreign"), other_crl, bootstrap=True, identity=other["mldsa44"])
    require(foreign != latest, "foreign issuer fixture reused the local record")
    corrupt = latest[:-1] + bytes([latest[-1] ^ 1])
    for i, invalid in enumerate((foreign, corrupt)):
        refuse(fresh, revoked, latest, checkpoint=invalid)
        refuse_missing_store(args, alternate, directory(f"invalid-{i}"), revoked, invalid, bootstrap=True)
        refused += 1
    return accepted, refused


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
    total_accepted = 0
    total_refused = 0
    with tempfile.TemporaryDirectory(prefix="custody-recovery-", dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            accepted, refused = exercise(args, Path(tmp) / issuer, issuer)
            require(accepted == 9 and refused == 14,
                    "recovery case counter did not match the fixed matrix")
            total_accepted += accepted
            total_refused += refused
            print(
                f"PASS issuer={issuer} recovery_acceptances={accepted} "
                f"required_refusals={refused}"
            )
    require(total_accepted == 27 and total_refused == 42,
            "aggregate recovery counter did not match the fixed matrix")
    print(
        f"PASS all three ML-DSA issuers recovery_acceptances={total_accepted} "
        f"required_refusals={total_refused}"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Expose only a stable failure class; subprocess output may contain
        # configured identifiers or private temporary paths.
        print(f"FAIL custody recovery ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
