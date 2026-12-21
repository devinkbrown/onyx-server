#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise offline CT checkpoint replacement across ML-DSA authorities.

The driver creates private, disposable authorities and signed lists beneath
``.zig-cache/rmap-quic-proof``. It invokes only the local checkpoint client;
no listener is opened and no key material is printed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

import armor_ct_checkpoint_interop as checkpoint
import armor_ct_log_list as lists
import armor_ct_v2_interop as ct
import armor_quic_status_interop as vec

STATE_RECORD = checkpoint.STATE_RECORD
PROCESS_TIMEOUT = checkpoint.PROCESS_TIMEOUT
NAME = "localhost"
MIN_LOGS = 1


def replace_authority(
    client: Path,
    env: dict[str, str],
    state: Path,
    *,
    authority: Path,
    old_authority: Path,
    restore_record: Path,
    list_path: Path,
    name: str = NAME,
    min_logs: int = MIN_LOGS,
) -> subprocess.CompletedProcess[bytes]:
    """Run one explicit authority replacement and return its bounded result.

    This small public helper is also used by the CT TLS interoperability
    driver. The caller supplies the new authority pin and the independently
    retained old checkpoint record.
    """
    command = [
        str(client), "--bootstrap", "--state", str(state),
        "--authority", str(authority), "--replace-authority", str(old_authority),
        "--restore-record", str(restore_record), "--name", name,
        "--min-logs", str(min_logs), "--list", str(list_path),
    ]
    try:
        result = subprocess.run(
            command,
            cwd=state.parent,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=PROCESS_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise vec.HarnessFailure("CT authority replacement exceeded its process bound") from exc
    except OSError as exc:
        raise vec.HarnessFailure(
            f"could not run CT authority replacement ({type(exc).__name__})"
        ) from None
    vec.require(
        len(result.stdout) <= vec.MAX_PROCESS_OUTPUT and
        len(result.stderr) <= vec.MAX_PROCESS_OUTPUT,
        "CT authority replacement produced oversized output",
    )
    return result


def _expected_decision(
    result: subprocess.CompletedProcess[bytes], fixture: lists.SignedListFixture,
    decision: str, label: str,
) -> None:
    expected = f"{decision} {fixture.checkpoint}\n".encode("ascii")
    vec.require(
        result.returncode == 0 and result.stdout == expected and not result.stderr,
        f"{label}: replacement did not preserve one clean {decision} decision "
        f"(status={result.returncode}, stdout-bytes={len(result.stdout)}, "
        f"stderr-bytes={len(result.stderr)})",
    )


def _expect_refusal(
    result: subprocess.CompletedProcess[bytes], expected_error: str, label: str,
) -> None:
    expected = f"{expected_error}\n".encode("ascii")
    vec.require(
        result.returncode == 1 and result.stdout == b"" and result.stderr == expected,
        f"{label}: expected exact {expected_error} refusal "
        f"(status={result.returncode}, stdout-bytes={len(result.stdout)}, "
        f"stderr-bytes={len(result.stderr)})",
    )


def _assert_empty(state: Path, label: str) -> None:
    vec.require(state.is_dir(), f"{label}: destination state directory disappeared")
    vec.require(not any(state.iterdir()), f"{label}: refusal left destination artifacts")


def _tree_snapshot(root: Path) -> dict[str, tuple[int, bytes]]:
    return {
        path.relative_to(root).as_posix(): (path.stat().st_mode & 0o7777, path.read_bytes())
        for path in sorted(root.rglob("*")) if path.is_file()
    }


def _write_retained_record(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o600)


def _save_old_decision(
    client: Path,
    env: dict[str, str],
    work: Path,
    fixture: lists.SignedListFixture,
    old_authority: Path,
    stem: str,
    decision: str,
) -> tuple[Path, Path, bytes, dict[str, tuple[int, bytes]]]:
    state = checkpoint.state_directory(work, f"old-{stem}")
    checkpoint.accepted(client, env, state, fixture, bootstrap=True, decision=decision)
    original = checkpoint.check_record(
        state, fixture, old_authority, NAME, f"{stem} old state",
    )
    retained = work / f"{stem}.retained-record"
    _write_retained_record(retained, original)
    snapshot = _tree_snapshot(state)
    vec.require(snapshot == {STATE_RECORD: (0o600, original)},
                f"{stem}: old state was not a single private record")
    return state, retained, original, snapshot


def _run_rotation(client, env, work, pair, kind, old_fixture, new_fixture, next_fixture, decision):
    stem = f"{pair.label}-{kind}"
    old_authority, new_authority = old_fixture.authority_path, new_fixture.authority_path
    old_state, retained, old_record, old_snapshot = _save_old_decision(
        client, env, work, old_fixture, old_authority, stem, decision,
    )
    vec.require(old_fixture.checkpoint == new_fixture.checkpoint,
                f"{stem}: resigning changed the old decision checkpoint")
    state = checkpoint.state_directory(work, f"rotated-{stem}")
    result = replace_authority(
        client, env, state, authority=new_authority, old_authority=old_authority,
        restore_record=retained, list_path=new_fixture.list_path,
    )
    _expected_decision(result, new_fixture, decision, f"{stem} direct replacement")
    rotated = checkpoint.check_record(
        state, new_fixture, new_authority, NAME, f"{stem} new pin",
    )
    vec.require(rotated[73:113] == old_record[73:113],
                f"{stem}: replacement changed the accepted version or payload hash")
    vec.require(_tree_snapshot(old_state) == old_snapshot and retained.read_bytes() == old_record,
                f"{stem}: replacement modified the old state or retained record")

    checkpoint.accepted(client, env, state, new_fixture, decision=decision)
    vec.require(checkpoint.read_record(state, f"{stem} restart") == rotated,
                f"{stem}: restart changed the replacement record")

    # The old signer is no longer trusted, even for the exact accepted payload.
    checkpoint.refused(
        client, env, state, old_fixture, authority=new_authority,
        expected_error="BadSignature" if pair.old_algorithm == pair.new_algorithm else "InvalidJws",
    )
    vec.require(checkpoint.read_record(state, f"{stem} old issuer refusal") == rotated,
                f"{stem}: old-key refusal changed the new record")

    checkpoint.accepted(client, env, state, next_fixture, decision="accept")
    advanced = checkpoint.check_record(
        state, next_fixture, new_authority, NAME, f"{stem} next version",
    )
    checkpoint.refused(client, env, state, new_fixture, expected_error="VersionRollback")
    vec.require(checkpoint.read_record(state, f"{stem} rollback") == advanced,
                f"{stem}: rollback attempt changed the advanced record")
    return rotated, retained


def _exercise_withdraw_restore(openssl, env, client, work, pair, withdrawal, active_log, now, retained):
    snapshot = work / "new-authority-record"
    _write_retained_record(snapshot, retained)
    missing = work / "missing-withdrawal.jws"
    active = checkpoint.issue_fixture(
        openssl, env, work, withdrawal.signing_key_path, withdrawal.authority_path,
        pair.new_algorithm, "stale-active", int(withdrawal.payload["version"]) - 1, [active_log], now,
    )
    for bootstrap, label in ((True, "empty"), (False, "stale")):
        state = checkpoint.state_directory(work, f"restore-{label}")
        if not bootstrap:
            checkpoint.accepted(client, env, state, active, bootstrap=True)
        # Retain a known withdrawal even when we cannot read its signed list.
        checkpoint.refused(client, env, state, withdrawal, list_path=missing,
                           bootstrap=bootstrap, restore_record=snapshot, expected_error="FileNotFound")
        vec.require(checkpoint.read_record(state, label) == retained, f"{label}: lost withdrawal")
        checkpoint.refused(client, env, state, active, expected_error="VersionRollback")
        checkpoint.accepted(client, env, state, withdrawal, decision="withdraw")
        vec.require(checkpoint.read_record(state, label) == retained, f"{label}: withdrawal changed")


def _run_negative_matrix(openssl, client, env, work, pair, old, new, retained, other_log, now):
    checks = 0
    inputs = dict(authority=new.authority_path, old_authority=old.authority_path,
                  restore_record=retained, list_path=new.list_path)
    original = retained.read_bytes()

    def reject(label, error, **overrides):
        nonlocal checks
        state = checkpoint.state_directory(work, f"refused-{label}")
        result = replace_authority(client, env, state, **(inputs | overrides))
        _expect_refusal(result, error, label)
        _assert_empty(state, label)
        vec.require(retained.read_bytes() == original, f"{label}: retained decision changed")
        checks += 1
        return state

    base = old.payload
    version = int(base["version"])
    for label, payload, error in (
        ("higher", dict(base, version=version + 1), "ReplacementCheckpointMismatch"),
        ("lower", dict(base, version=version - 1), "ReplacementCheckpointMismatch"),
        ("different-log", dict(base, logs=[other_log]), "ReplacementCheckpointMismatch"),
        ("expired", dict(base, expires=now), "Expired"),
        ("not-yet-valid", dict(base, not_before=now + 1800), "NotYetValid"),
    ):
        fixture = lists.write_signed_policy(
            openssl, env, work, new.signing_key_path, new.authority_path,
            pair.new_algorithm, payload, stem=f"negative-{label}",
        )
        reject(label, error, list_path=fixture.list_path)

    reject("wrong-name", "ReplacementRecordBindingMismatch", name="other.test")
    reject("wrong-quorum", "ReplacementRecordBindingMismatch", min_logs=2)
    _, other_pin = lists.create_authority(openssl, env, work, pair.old_algorithm, stem="other-old")
    reject("wrong-old", "ReplacementRecordBindingMismatch", old_authority=other_pin)
    malformed = work / "invalid.der"
    malformed.write_bytes(b"not a SubjectPublicKeyInfo")
    reject("invalid-old", "InvalidReplacementAuthority", old_authority=malformed)
    reject("invalid-new", "InvalidAuthority", authority=malformed)
    reject("same-key", "ReplacementAuthoritySame", authority=old.authority_path,
           list_path=old.list_path)
    reject("damaged", "BadChecksum", restore_record=checkpoint.damaged_copy(work, retained, "old"))
    reject("missing-backup", "FileNotFound", restore_record=work / "missing.record")

    wrong_key, wrong_pin = lists.create_authority(openssl, env, work, pair.new_algorithm, stem="other-new")
    other = lists.write_signed_policy(openssl, env, work, wrong_key, wrong_pin, pair.new_algorithm,
                                      new.payload, stem="wrong-issuer")
    reject("wrong-issuer", "BadSignature", list_path=other.list_path)
    missing = reject("missing-list", "FileNotFound", list_path=work / "missing.jws")
    checkpoint.refused(client, env, missing, old, authority=new.authority_path, bootstrap=True,
                       expected_error="BadSignature" if pair.old_algorithm == pair.new_algorithm else "InvalidJws")
    _assert_empty(missing, "old list after missing replacement")
    checks += 1

    existing = checkpoint.state_directory(work, "existing-destination")
    checkpoint.accepted(client, env, existing, old, bootstrap=True)
    before = _tree_snapshot(existing)
    result = replace_authority(client, env, existing, **inputs)
    _expect_refusal(result, "RecordExists", "existing destination")
    vec.require(_tree_snapshot(existing) == before, "existing destination changed")
    return checks + 1


@dataclass(frozen=True)
class RotationPair:
    old_algorithm: str
    new_algorithm: str
    label: str


def _run_pair(
    openssl: str,
    client: Path,
    env: dict[str, str],
    work: Path,
    pair: RotationPair,
    logs: tuple[dict[str, object], dict[str, object]],
    now: int,
    *,
    negatives: bool = False,
) -> tuple[int, int]:
    pair_dir = work / pair.label
    pair_dir.mkdir(mode=0o700)
    pair_dir.chmod(0o700)
    old_signer, old_authority = lists.create_authority(
        openssl, env, pair_dir, pair.old_algorithm, stem=f"{pair.label}-old",
    )
    new_signer, new_authority = lists.create_authority(
        openssl, env, pair_dir, pair.new_algorithm, stem=f"{pair.label}-new",
    )
    active_payload = lists.policy_payload(10, [logs[0]], 1, now - 60, now + 3600)
    withdrawn_payload = lists.policy_payload(20, [], 0, now - 60, now + 3600)
    cases = (
        ("active", active_payload, "accept", [logs[1]], 1),
        ("withdrawn", withdrawn_payload, "withdraw", [logs[0]], 1),
    )
    transitions = 0
    refusal_count = 0
    for kind, old_payload, decision, next_logs, next_quorum in cases:
        old_fixture = lists.write_signed_policy(
            openssl, env, pair_dir, old_signer, old_authority, pair.old_algorithm,
            old_payload, stem=f"{pair.label}-{kind}-old",
        )
        new_fixture = lists.write_signed_policy(
            openssl, env, pair_dir, new_signer, new_authority, pair.new_algorithm,
            old_payload, stem=f"{pair.label}-{kind}-resigned",
        )
        next_payload = lists.policy_payload(
            int(old_payload["version"]) + 1, next_logs, next_quorum,
            now - 60, now + 3600,
        )
        next_fixture = lists.write_signed_policy(
            openssl, env, pair_dir, new_signer, new_authority, pair.new_algorithm,
            next_payload, stem=f"{pair.label}-{kind}-next",
        )
        rotated_record, retained = _run_rotation(
            client, env, pair_dir, pair, kind, old_fixture, new_fixture, next_fixture, decision,
        )
        transitions += 1
        refusal_count += 2  # old issuer and rollback
        if decision == "withdraw":
            _exercise_withdraw_restore(openssl, env, client, pair_dir, pair, new_fixture,
                                       logs[0], now, rotated_record)
            refusal_count += 4  # two missing lists and two stale-list refusals
        if negatives and kind == "active":
            refusal_count += _run_negative_matrix(
                openssl, client, env, pair_dir, pair, old_fixture, new_fixture, retained, logs[1], now,
            )
    return transitions, refusal_count


def execute(openssl: str, client: Path, env: dict[str, str], work: Path) -> tuple[str, int, int]:
    version_line = vec.openssl_text(openssl, env, work, "version").strip()
    vec.require(vec.OPENSSL_VERSION.match(version_line) is not None,
                "CT authority rotation requires OpenSSL 3.5 or 4")
    _, ed_spki = ct.create_log(openssl, env, work, "rotation-ed25519", "ed25519")
    _, ecdsa_spki = ct.create_log(openssl, env, work, "rotation-ecdsa", "ecdsa")
    now = int(time.time())
    log_a = lists.log_entry(
        ct.LOG_IDS["ed25519"], "ed25519", ed_spki.read_bytes(),
        (now - 60) * 1000, (now + 3600) * 1000,
    )
    log_b = lists.log_entry(
        ct.LOG_IDS["ecdsa"], "ecdsa_secp256r1_sha256", ecdsa_spki.read_bytes(),
        (now - 60) * 1000, (now + 3600) * 1000,
    )
    pairs = (
        RotationPair("ML-DSA-44", "ML-DSA-65", "mldsa44-to-65"),
        RotationPair("ML-DSA-65", "ML-DSA-87", "mldsa65-to-87"),
        RotationPair("ML-DSA-87", "ML-DSA-44", "mldsa87-to-44"),
        RotationPair("ML-DSA-65", "ML-DSA-65", "mldsa65-same-size"),
    )
    transitions = 0
    negatives = 0
    for index, pair in enumerate(pairs):
        pair_transitions, pair_refusals = _run_pair(
            openssl, client, env, work, pair, (log_a, log_b), now,
            negatives=(index == 0),
        )
        transitions += pair_transitions
        negatives += pair_refusals
        print(f"PASS {pair.old_algorithm}->{pair.new_algorithm}: "
              f"{pair_transitions} replacements, {pair_transitions} policy restarts, "
              f"{pair_transitions} withdrawal restores, {pair_refusals} refusals", flush=True)
    return version_line.split(" (")[0], transitions, negatives


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--client", required=True, help="built signed CT checkpoint client executable")
    args = parser.parse_args()
    if sys.platform != "linux":
        raise vec.HarnessFailure("CT authority replacement process interop requires Linux")

    old_umask = os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    env = {
        "LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
        "OPENSSL_CONF": os.devnull,
    }
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    try:
        openssl = vec.resolve_executable(args.openssl, "openssl")
        client = Path(vec.resolve_executable(args.client, "CT checkpoint client"))
        vec.SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ct-authority-rotation-", dir=vec.SCRATCH.resolve()) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            openssl_version, transitions, negatives = execute(openssl, client, env, work)
        print(f"PASS {openssl_version} CT authority rotation: {transitions} direct replacements, "
              f"{transitions} same-policy restarts, {transitions} future advances, "
              f"{transitions} retained-withdrawal restarts, {negatives} exact refusal cases")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (vec.HarnessFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        detail = str(exc) if isinstance(exc, vec.HarnessFailure) else type(exc).__name__
        sys.exit(f"FAIL CT authority rotation: {detail}")
