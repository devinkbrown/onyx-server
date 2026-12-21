#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the local signed CT checkpoint tool across process restarts.

All list authorities, signatures, state directories, and records are disposable
and private under ``.zig-cache/rmap-quic-proof``. Each check invokes a fresh
client process; no network listener is opened.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

import armor_ct_log_list as lists
import armor_ct_v2_interop as ct
import armor_quic_status_interop as vec

STATE_RECORD = "ct-log-list-state"
STATE_RECORD_BYTES = 145
AUTHORITY_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
PROCESS_TIMEOUT = 30


def state_directory(parent: Path, name: str) -> Path:
    path = parent / name
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def client_command(
    client: Path,
    state: Path,
    authority: Path,
    name: str,
    list_path: Path,
    *,
    min_logs: int | None = None,
    bootstrap: bool = False,
    checkpoint: str | None = None,
    restore_record: Path | None = None,
) -> list[str]:
    command = [str(client), "--state", str(state), "--authority", str(authority),
               "--name", name, "--list", str(list_path)]
    if min_logs is not None:
        command.extend(("--min-logs", str(min_logs)))
    if bootstrap:
        command.append("--bootstrap")
    if checkpoint is not None:
        command.extend(("--checkpoint", checkpoint))
    if restore_record is not None:
        command.extend(("--restore-record", str(restore_record)))
    return command


def invoke(
    client: Path,
    env: dict[str, str],
    state: Path,
    fixture: lists.SignedListFixture,
    *,
    authority: Path | None = None,
    name: str = "localhost",
    list_path: Path | None = None,
    min_logs: int | None = None,
    bootstrap: bool = False,
    checkpoint: str | None = None,
    restore_record: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(
            client_command(
                client,
                state,
                authority or fixture.authority_path,
                name,
                list_path or fixture.list_path,
                min_logs=min_logs,
                bootstrap=bootstrap,
                checkpoint=checkpoint,
                restore_record=restore_record,
            ),
            cwd=state.parent,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=PROCESS_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise vec.HarnessFailure("CT checkpoint client exceeded its process bound") from exc
    except OSError as exc:
        raise vec.HarnessFailure(f"could not run CT checkpoint client ({type(exc).__name__})") from None
    vec.require(len(result.stdout) <= vec.MAX_PROCESS_OUTPUT and
                len(result.stderr) <= vec.MAX_PROCESS_OUTPUT,
                "CT checkpoint client produced oversized output")
    return result


def accepted(
    client: Path,
    env: dict[str, str],
    state: Path,
    fixture: lists.SignedListFixture,
    *,
    authority: Path | None = None,
    name: str = "localhost",
    min_logs: int | None = None,
    bootstrap: bool = False,
    checkpoint: str | None = None,
    restore_record: Path | None = None,
    decision: str = "accept",
) -> None:
    result = invoke(
        client, env, state, fixture, authority=authority, name=name,
        min_logs=min_logs, bootstrap=bootstrap, checkpoint=checkpoint,
        restore_record=restore_record,
    )
    expected = f"{decision} {fixture.checkpoint}\n".encode("ascii")
    vec.require(result.returncode == 0 and result.stdout == expected and not result.stderr,
                f"expected one clean {decision} decision (status={result.returncode}, "
                f"stdout-bytes={len(result.stdout)}, stderr-bytes={len(result.stderr)})")


def refused(
    client: Path,
    env: dict[str, str],
    state: Path,
    fixture: lists.SignedListFixture,
    *,
    authority: Path | None = None,
    name: str = "localhost",
    list_path: Path | None = None,
    min_logs: int | None = None,
    bootstrap: bool = False,
    checkpoint: str | None = None,
    restore_record: Path | None = None,
    expected_error: str | None = None,
) -> None:
    result = invoke(
        client, env, state, fixture, authority=authority, name=name,
        list_path=list_path, min_logs=min_logs, bootstrap=bootstrap,
        checkpoint=checkpoint, restore_record=restore_record,
    )
    vec.require(result.returncode == 1 and result.stdout == b"",
                "expected an empty-stdout CT checkpoint refusal")
    if expected_error is not None:
        vec.require(result.stderr == f"{expected_error}\n".encode("ascii"),
                    f"expected CT checkpoint refusal {expected_error}")


def read_record(state: Path, label: str) -> bytes:
    record_path = state / STATE_RECORD
    vec.require(record_path.is_file(), f"{label}: state record was not created")
    vec.require(record_path.stat().st_mode & 0o7777 == 0o600,
                f"{label}: state record is not private mode 0600")
    data = record_path.read_bytes()
    vec.require(len(data) == STATE_RECORD_BYTES, f"{label}: state record is not 145 bytes")
    vec.require(data[:8] == b"ONYXCT1\x00", f"{label}: state record magic mismatch")
    vec.require(data[113:145] == hashlib.sha256(data[:113]).digest(),
                f"{label}: state record checksum mismatch")
    return data


def check_record(
    state: Path,
    fixture: lists.SignedListFixture,
    authority: Path,
    name: str,
    label: str,
    *,
    min_logs: int = 1,
) -> bytes:
    vec.require(state.stat().st_mode & 0o7777 == 0o700,
                f"{label}: state directory is not private mode 0700")
    data = read_record(state, label)
    vec.require(data[8:40] == hashlib.sha256(authority.read_bytes()).digest(),
                f"{label}: state record authority binding mismatch")
    vec.require(data[40:72] == hashlib.sha256(name.encode("ascii")).digest(),
                f"{label}: state record name binding mismatch")
    vec.require(data[72] == min_logs,
                f"{label}: state record quorum mismatch")
    vec.require(int.from_bytes(data[73:81], "big") == fixture.payload["version"],
                f"{label}: state record version mismatch")
    vec.require(data[81:113].hex() == fixture.payload_sha256,
                f"{label}: state record digest mismatch")
    return data


def issue_fixture(
    openssl: str,
    env: dict[str, str],
    work: Path,
    signing_key: Path,
    authority: Path,
    algorithm: str,
    label: str,
    version: int,
    logs: list[dict[str, object]],
    now: int,
    *,
    aud: str = "localhost",
    quorum: int = 1,
) -> lists.SignedListFixture:
    payload = lists.policy_payload(version, logs, quorum, now - 60, now + 3600, aud=aud)
    return lists.write_signed_policy(
        openssl, env, work, signing_key, authority, algorithm, payload, stem=label,
    )


def run_algorithm(
    openssl: str,
    client: Path,
    env: dict[str, str],
    work: Path,
    algorithm: str,
    now: int,
) -> None:
    label = algorithm.lower().replace("-", "")
    private = work / f"fixtures-{label}"
    private.mkdir(mode=0o700)
    private.chmod(0o700)
    signer, authority = lists.create_authority(
        openssl, env, private, algorithm, stem=f"authority-{label}",
    )
    other_signer, other_authority = lists.create_authority(
        openssl, env, private, algorithm, stem=f"other-authority-{label}",
    )
    _, ed_spki = ct.create_log(openssl, env, private, f"ed25519-{label}", "ed25519")
    _, ecdsa_spki = ct.create_log(openssl, env, private, f"ecdsa-{label}", "ecdsa")
    log_a = lists.log_entry(ct.LOG_IDS["ed25519"], "ed25519", ed_spki.read_bytes(),
                            (now - 60) * 1000, (now + 3600) * 1000)
    log_b = lists.log_entry(ct.LOG_IDS["ecdsa"], "ecdsa_secp256r1_sha256", ecdsa_spki.read_bytes(),
                            (now - 60) * 1000, (now + 3600) * 1000)

    first = issue_fixture(openssl, env, private, signer, authority, algorithm,
                          f"{label}-v1", 1, [log_a], now)
    first_repeat = issue_fixture(openssl, env, private, signer, authority, algorithm,
                                 f"{label}-v1-repeat", 1, [log_a], now)
    conflict = issue_fixture(openssl, env, private, signer, authority, algorithm,
                             f"{label}-v1-conflict", 1, [log_b], now)
    second = issue_fixture(openssl, env, private, signer, authority, algorithm,
                           f"{label}-v2", 2, [log_a], now)
    withdrawal = issue_fixture(openssl, env, private, signer, authority, algorithm,
                               f"{label}-v3-withdraw", 3, [], now, quorum=0)
    replacement = issue_fixture(openssl, env, private, signer, authority, algorithm,
                                f"{label}-v4", 4, [log_b], now)
    fifth = issue_fixture(openssl, env, private, signer, authority, algorithm,
                          f"{label}-v5", 5, [log_a], now)
    wrong_authority = issue_fixture(openssl, env, private, other_signer, other_authority,
                                    algorithm, f"{label}-v5-other-authority", 5, [log_a], now)
    wrong_name = issue_fixture(openssl, env, private, signer, authority, algorithm,
                               f"{label}-v5-other-name", 5, [log_a], now, aud="other.test")

    state = state_directory(work, f"state-{label}")
    accepted(client, env, state, first, bootstrap=True)
    first_record = check_record(state, first, first.authority_path, "localhost", f"{label} bootstrap")
    accepted(client, env, state, first_repeat)
    vec.require(read_record(state, f"{label} idempotent restart") == first_record,
                f"{label}: idempotent restart changed the state record")
    refused(client, env, state, first, bootstrap=True, expected_error="RecordExists")
    refused(client, env, state, conflict, expected_error="CheckpointConflict")
    vec.require(read_record(state, f"{label} same-version conflict") == first_record,
                f"{label}: same-version conflict changed the state record")
    accepted(client, env, state, second)
    second_record = check_record(state, second, second.authority_path, "localhost", f"{label} version 2")
    refused(client, env, state, first, expected_error="VersionRollback")
    vec.require(read_record(state, f"{label} rollback") == second_record,
                f"{label}: rollback changed the state record")
    accepted(client, env, state, withdrawal, decision="withdraw")
    withdrawal_record = check_record(state, withdrawal, withdrawal.authority_path,
                                      "localhost", f"{label} withdrawal")
    accepted(client, env, state, replacement)
    replacement_record = check_record(state, replacement, replacement.authority_path,
                                       "localhost", f"{label} post-withdrawal replacement")

    refused(client, env, state, wrong_authority, authority=wrong_authority.authority_path,
            expected_error="BindingMismatch")
    refused(client, env, state, wrong_name, name="other.test", expected_error="BindingMismatch")
    vec.require(read_record(state, f"{label} binding refusal") == replacement_record,
                f"{label}: binding refusal changed the state record")

    directory_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refused(client, env, state, replacement, expected_error="DirectoryBusy")
    finally:
        fcntl.flock(directory_fd, fcntl.LOCK_UN)
        os.close(directory_fd)
    vec.require(read_record(state, f"{label} concurrent writer") == replacement_record,
                f"{label}: concurrent writer attempt changed the state record")

    # An external checkpoint may advance an already populated directory, but
    # it cannot lower the durable version floor.
    accepted(client, env, state, fifth, checkpoint=fifth.checkpoint)
    fifth_record = check_record(state, fifth, fifth.authority_path, "localhost", f"{label} higher external floor")
    refused(client, env, state, fifth, checkpoint=replacement.checkpoint,
            expected_error="CheckpointRollback")
    vec.require(read_record(state, f"{label} lower external floor") == fifth_record,
                f"{label}: lower external floor changed the state record")
    refused(client, env, state, fifth, min_logs=2, expected_error="BindingMismatch")

    # A new store without a checkpoint must not bootstrap implicitly.
    missing_state = state_directory(work, f"state-{label}-missing-record")
    refused(client, env, missing_state, first, expected_error="RecordMissing")
    vec.require(not (missing_state / STATE_RECORD).exists(),
                f"{label}: missing-record refusal created a state record")
    insecure_state = work / f"state-{label}-insecure-directory"
    insecure_state.mkdir(mode=0o755)
    insecure_state.chmod(0o755)
    refused(client, env, insecure_state, first, bootstrap=True)
    symlink_target = state_directory(work, f"state-{label}-symlink-target")
    symlink_state = work / f"state-{label}-symlink"
    symlink_state.symlink_to(symlink_target, target_is_directory=True)
    refused(client, env, symlink_state, first, bootstrap=True)

    # Supplying an external checkpoint to an empty store persists it before
    # trying to read the list, so a failed input attempt cannot erase the floor.
    restored_checkpoint = state_directory(work, f"state-{label}-external-checkpoint")
    missing_list = work / f"{label}-does-not-exist.jws"
    refused(client, env, restored_checkpoint, second, list_path=missing_list,
            bootstrap=True, checkpoint=second.checkpoint, expected_error="FileNotFound")
    check_record(restored_checkpoint, second, second.authority_path, "localhost",
                 f"{label} retained external checkpoint after missing list")
    accepted(client, env, restored_checkpoint, second)

    # Restore a byte-exact supervisor record into an empty private directory.
    snapshot = work / f"{label}-supervisor-record"
    snapshot.write_bytes(fifth_record)
    snapshot.chmod(0o600)
    restored_record = state_directory(work, f"state-{label}-restored-record")
    accepted(client, env, restored_record, fifth, bootstrap=True, restore_record=snapshot)
    restored_bytes = check_record(restored_record, fifth, fifth.authority_path,
                                  "localhost", f"{label} restored external record")
    vec.require(restored_bytes == fifth_record,
                f"{label}: byte-exact restored record was not retained")

    restore_existing = state_directory(work, f"state-{label}-restore-existing")
    accepted(client, env, restore_existing, first, bootstrap=True)
    accepted(client, env, restore_existing, second)
    accepted(client, env, restore_existing, fifth, restore_record=snapshot)
    existing_record = check_record(restore_existing, fifth, fifth.authority_path,
                                   "localhost", f"{label} higher restored floor")
    vec.require(existing_record == fifth_record,
                f"{label}: higher restored floor did not reconcile to the saved record")
    older_snapshot = work / f"{label}-older-supervisor-record"
    older_snapshot.write_bytes(replacement_record)
    older_snapshot.chmod(0o600)
    refused(client, env, restore_existing, fifth, restore_record=older_snapshot,
            expected_error="CheckpointRollback")
    vec.require(read_record(restore_existing, f"{label} lower restored floor") == existing_record,
                f"{label}: lower restored floor changed the state record")

    refused(client, env, state_directory(work, f"state-{label}-restore-authority"), fifth,
            authority=wrong_authority.authority_path, list_path=missing_list,
            bootstrap=True, restore_record=snapshot, expected_error="BindingMismatch")
    refused(client, env, state_directory(work, f"state-{label}-restore-name"), fifth,
            name="other.test", list_path=missing_list, bootstrap=True,
            restore_record=snapshot, expected_error="BindingMismatch")
    refused(client, env, state_directory(work, f"state-{label}-restore-quorum"), fifth,
            min_logs=2, list_path=missing_list, bootstrap=True,
            restore_record=snapshot, expected_error="BindingMismatch")
    refused(client, env, state_directory(work, f"state-{label}-restore-checksum"), fifth,
            list_path=missing_list, bootstrap=True,
            restore_record=damaged_copy(work, snapshot, label), expected_error="BadChecksum")
    refused(client, env, state_directory(work, f"state-{label}-restore-plus-checkpoint"), fifth,
            list_path=missing_list, bootstrap=True, restore_record=snapshot,
            checkpoint=fifth.checkpoint, expected_error="DuplicateArgument")

    corrupt_state = state_directory(work, f"state-{label}-corrupt-local-record")
    accepted(client, env, corrupt_state, first, bootstrap=True)
    corrupt_path = corrupt_state / STATE_RECORD
    corrupt = bytearray(corrupt_path.read_bytes())
    corrupt[81] ^= 1
    corrupt_path.write_bytes(corrupt)
    corrupt_path.chmod(0o600)
    refused(client, env, corrupt_state, second, expected_error="BadChecksum")

    print(f"PASS {algorithm} checkpoint restart, rollback, withdrawal, restore, and binding", flush=True)


def damaged_copy(work: Path, record: Path, label: str) -> Path:
    damaged = work / f"{label}-damaged-record"
    data = bytearray(record.read_bytes())
    data[-1] ^= 1
    damaged.write_bytes(data)
    damaged.chmod(0o600)
    return damaged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--client", required=True, help="built signed CT checkpoint client executable")
    args = parser.parse_args()
    if sys.platform != "linux":
        raise vec.HarnessFailure("CT checkpoint process interop requires Linux")

    old_umask = os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath), "OPENSSL_CONF": os.devnull}
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    try:
        openssl = vec.resolve_executable(args.openssl, "openssl")
        client = Path(vec.resolve_executable(args.client, "CT checkpoint client"))
        vec.SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
        version = vec.run((openssl, "version"), cwd=vec.SCRATCH, env=env).decode("ascii", "replace").strip()
        vec.require(vec.OPENSSL_VERSION.match(version) is not None,
                    "CT checkpoint interop requires OpenSSL 3.5 or 4")
        with tempfile.TemporaryDirectory(prefix="ct-checkpoint-", dir=vec.SCRATCH.resolve()) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            now = int(time.time())
            for algorithm in AUTHORITY_ALGORITHMS:
                run_algorithm(openssl, client, env, work, algorithm, now)
        print(f"PASS {version.split(' (')[0]} CT checkpoint process interop (3 ML-DSA authorities)")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (vec.HarnessFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        detail = str(exc) if isinstance(exc, vec.HarnessFailure) else type(exc).__name__
        sys.exit(f"FAIL CT checkpoint interop: {detail}")
