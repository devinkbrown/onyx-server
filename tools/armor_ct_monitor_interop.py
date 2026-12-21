#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent RFC 9162 CT v2 offline monitor fixtures and CLI interop."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_ct_log_list as policy  # noqa: E402
import armor_ct_v2_interop as ct  # noqa: E402
import armor_quic_status_interop as vec  # noqa: E402

SCRATCH = vec.SCRATCH
MAX_OUTPUT = 64 * 1024


def sha256_hash(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _u64(value: int) -> bytes:
    return value.to_bytes(8, "big")


def _vector(value: bytes, width: int) -> bytes:
    if len(value) >= 1 << (width * 8):
        raise vec.HarnessFailure("fixture vector exceeds its RFC length field")
    return len(value).to_bytes(width, "big") + value


def _split_power(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def merkle_hash(entries: list[bytes]) -> bytes:
    """RFC 9162 §2.1.1 recursive MTH over serialized TransItems."""
    if not entries:
        return sha256_hash(b"")
    if len(entries) == 1:
        return sha256_hash(b"\x00", entries[0])
    k = _split_power(len(entries))
    return sha256_hash(b"\x01", merkle_hash(entries[:k]), merkle_hash(entries[k:]))


def inclusion_path(entries: list[bytes], index: int) -> list[bytes]:
    if not entries or not 0 <= index < len(entries):
        raise ValueError("inclusion index is outside the tree")
    if len(entries) == 1:
        return []
    k = _split_power(len(entries))
    if index < k:
        return inclusion_path(entries[:k], index) + [merkle_hash(entries[k:])]
    return inclusion_path(entries[k:], index - k) + [merkle_hash(entries[:k])]


def consistency_path(entries: list[bytes], old_size: int) -> list[bytes]:
    """RFC 9162 §2.1.4.1 SUBPROOF(m, D_n, true)."""
    if not 0 < old_size < len(entries):
        raise ValueError("consistency proof needs 0 < old size < new size")

    def subproof(m: int, part: list[bytes], complete: bool) -> list[bytes]:
        n = len(part)
        if m == n:
            return [] if complete else [merkle_hash(part)]
        k = _split_power(n)
        if m <= k:
            return subproof(m, part[:k], complete) + [merkle_hash(part[k:])]
        return subproof(m - k, part[k:], False) + [merkle_hash(part[:k])]

    return subproof(old_size, entries, True)


def verify_inclusion(leaf_hash: bytes, index: int, size: int,
                     proof: list[bytes], root: bytes) -> bool:
    if size == 0 or index >= size or any(len(node) != 32 for node in proof):
        return False
    fn, sn, result = index, size - 1, leaf_hash
    for node in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            result = sha256_hash(b"\x01", node, result)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            result = sha256_hash(b"\x01", result, node)
        fn >>= 1
        sn >>= 1
    return sn == 0 and result == root


def verify_consistency(old_size: int, new_size: int, old_root: bytes,
                       new_root: bytes, proof: list[bytes]) -> bool:
    if not 0 < old_size < new_size or not proof or any(len(node) != 32 for node in proof):
        return False
    path = ([old_root] if old_size & (old_size - 1) == 0 else []) + proof
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    first_root = second_root = path[0]
    for node in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            first_root = sha256_hash(b"\x01", node, first_root)
            second_root = sha256_hash(b"\x01", node, second_root)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            second_root = sha256_hash(b"\x01", second_root, node)
        fn >>= 1
        sn >>= 1
    return sn == 0 and first_root == old_root and second_root == new_root


def entry_item(timestamp_ms: int, issuer_hash: bytes, tbs: bytes,
               entry_type: str, extensions: bytes = ct.EXTENSIONS) -> bytes:
    if entry_type not in ("x509", "precert") or len(issuer_hash) != 32:
        raise ValueError("invalid CT v2 entry fixture")
    kind = 0x0100 if entry_type == "x509" else 0x0101
    body = (_u64(timestamp_ms) + _vector(issuer_hash, 1) + _vector(tbs, 3) +
            _vector(extensions, 2))
    return kind.to_bytes(2, "big") + body


def sct_fixture(openssl: str, env: dict[str, str], work: Path,
                log_key: Path, log_id: bytes, scheme: str, tbs: bytes,
                issuer_hash: bytes, timestamp_ms: int, entry_type: str,
                stem: str) -> tuple[bytes, bytes]:
    sct_scheme = "ecdsa" if scheme == "ecdsa_secp256r1_sha256" else "ed25519"
    sct = ct.create_sct(openssl, env, work, stem=stem, log_id=log_id,
                        scheme=sct_scheme, key_path=log_key, tbs_der=tbs,
                        issuer_hash=issuer_hash, entry=entry_type,
                        timestamp_ms=timestamp_ms)
    # create_sct emits [u16 TransItem length][SCT TransItem]. Assert the
    # encoded identity and timestamp before deriving the separate tree entry.
    item = sct[2:]
    kind = (0x0102 if entry_type == "x509" else 0x0103).to_bytes(2, "big")
    vec.require(len(sct) >= 5 and len(sct) == int.from_bytes(sct[:2], "big") + 2 and item[:2] == kind,
                "CT fixture emitted a malformed SCT TransItem")
    id_len = item[2]
    timestamp_offset = 3 + id_len
    vec.require(item[3:timestamp_offset] == log_id and len(item) >= timestamp_offset + 8 and
                int.from_bytes(item[timestamp_offset:timestamp_offset + 8], "big") == timestamp_ms,
                "CT fixture SCT identity or timestamp differs")
    return ct.trans_item_list([sct]), entry_item(timestamp_ms, issuer_hash, tbs, entry_type)


def sign_log(openssl: str, env: dict[str, str], work: Path,
             key: Path, scheme: str, data: bytes, stem: str) -> bytes:
    message = work / f"{stem}.signed-data"
    signature = work / f"{stem}.signature"
    message.write_bytes(data)
    if scheme == "ecdsa_secp256r1_sha256":
        vec.run((openssl, "dgst", "-sha256", "-sign", key, "-out", signature, message),
                cwd=work, env=env)
    elif scheme == "ed25519":
        vec.run((openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key,
                 "-in", message, "-out", signature), cwd=work, env=env)
    else:
        raise ValueError("unsupported monitor log scheme")
    return signature.read_bytes()


def sth_item(openssl: str, env: dict[str, str], work: Path,
             key: Path, scheme: str, log_id: bytes, timestamp_ms: int,
             size: int, root: bytes, stem: str) -> bytes:
    if len(root) != 32:
        raise ValueError("STH root must be SHA-256")
    tree_head_data = _u64(timestamp_ms) + _u64(size) + _vector(root, 1) + b"\x00\x00"
    signature = sign_log(openssl, env, work, key, scheme, tree_head_data, stem)
    return b"\x01\x04" + _vector(log_id, 1) + tree_head_data + _vector(signature, 2)


def inclusion_item(log_id: bytes, size: int, index: int, path: list[bytes]) -> bytes:
    nodes = b"".join(_vector(node, 1) for node in path)
    return b"\x01\x06" + _vector(log_id, 1) + _u64(size) + _u64(index) + _vector(nodes, 2)


def consistency_item(log_id: bytes, old_size: int, new_size: int,
                     path: list[bytes]) -> bytes:
    nodes = b"".join(_vector(node, 1) for node in path)
    return b"\x01\x05" + _vector(log_id, 1) + _u64(old_size) + _u64(new_size) + _vector(nodes, 2)


def _dummy_entry(index: int, issuer_hash: bytes, tbs: bytes) -> bytes:
    return entry_item(index + 1, issuer_hash, tbs, "x509", b"")


def _tree(size: int, target: bytes, target_index: int,
          issuer_hash: bytes, tbs: bytes) -> list[bytes]:
    if not 0 <= target_index < size:
        raise ValueError("target leaf is outside the generated tree")
    return [target if i == target_index else _dummy_entry(i, issuer_hash, tbs)
            for i in range(size)]


def _write(work: Path, label: str, data: bytes) -> Path:
    path = work / f"{label}.bin"
    path.write_bytes(data)
    return path


def _run_monitor(ctx, label: str, fixture: policy.SignedListFixture,
                 leaf: Path, issuer_spki: Path, sct_list: bytes,
                 sth: bytes, inclusion: bytes, expected: tuple[int, int, bytes] | None,
                 *, max_age: int = 300, previous: bytes | None = None,
                 checkpoint: str | None = None,
                 consistency: bytes | None = None, expected_error: str | None = None) -> None:
    prefix = [*ctx.runner, ctx.client, str(fixture.authority_path), str(fixture.list_path),
              fixture.checkpoint if checkpoint is None else checkpoint,
              "localhost", str(max_age), str(leaf), str(issuer_spki),
              str(_write(ctx.work, f"{label}-sct", sct_list)),
              str(_write(ctx.work, f"{label}-sth", sth)),
              str(_write(ctx.work, f"{label}-inclusion", inclusion))]
    if previous is not None:
        if consistency is None:
            raise ValueError("previous STH requires a consistency file")
        prefix.extend((str(_write(ctx.work, f"{label}-previous", previous)),
                       str(_write(ctx.work, f"{label}-consistency", consistency))))
    try:
        result = subprocess.run(prefix, cwd=ctx.work, env=ctx.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise vec.HarnessFailure(f"{label}: monitor did not finish ({type(exc).__name__})") from None
    vec.require(len(result.stdout) <= MAX_OUTPUT and len(result.stderr) <= MAX_OUTPUT,
                f"{label}: monitor output exceeded its bound")
    if expected is not None:
        size, timestamp, root = expected
        wanted = f"OK {size} {timestamp} {root.hex()}\n".encode("ascii")
        vec.require(result.returncode == 0 and result.stdout == wanted and not result.stderr,
                    f"{label}: monitor did not accept the expected tree head "
                    f"(exit {result.returncode}, stdout={result.stdout[:120]!r}, stderr={result.stderr[:120]!r})")
        ctx.successes += 1
    else:
        refusal = re.fullmatch(rb"REFUSED [A-Za-z][A-Za-z0-9_]*\n", result.stderr)
        vec.require(result.returncode == 2 and not result.stdout and refusal is not None,
                    f"{label}: monitor did not return a bounded REFUSED error "
                    f"(exit {result.returncode}, stdout={result.stdout[:120]!r}, stderr={result.stderr[:120]!r})")
        if expected_error is not None:
            wanted = f"REFUSED {expected_error}\n".encode("ascii")
            vec.require(result.stderr == wanted,
                        f"{label}: expected {expected_error}, got {result.stderr.decode('ascii', 'replace').strip()}")
        ctx.refusals += 1


def _valid_policy(openssl: str, env: dict[str, str], work: Path,
                  authority_key: Path, authority_spki: Path, logs: list[dict[str, object]],
                  now: int, stem: str, *, expires: int | None = None,
                  signer: Path | None = None) -> policy.SignedListFixture:
    payload = policy.policy_payload(1, logs, 1, now - 60,
                                    expires if expires is not None else now + 86_400)
    return policy.write_signed_policy(openssl, env, work, signer or authority_key,
                                      authority_spki, "ML-DSA-65", payload, stem=stem)


def _durable_history(ctx, openssl, private, case, now, issuer_spki, authority_key, authority_spki,
                     scheme, fixture, log, sct_list, head, proof, previous, consistency, expected) -> None:
    # The native Linux supervisor uses fcntl. Keep the offline driver portable.
    import armor_ct_checkpoint_interop as cp

    state = cp.state_directory(private, f"{scheme}-state")

    def issue(version, logs, stem, expires=now + 86_400):
        payload = policy.policy_payload(version, logs, len(logs), now - 60, expires)
        return policy.write_signed_policy(openssl, ctx.env, private, authority_key, authority_spki,
                                          "ML-DSA-65", payload, stem=f"{stem}-{scheme}")

    def commit(label, signed, decision, bootstrap=False):
        result = cp.invoke(ctx.checkpoint_client, ctx.env, state, signed, bootstrap=bootstrap)
        line = f"{decision} {signed.checkpoint}\n".encode("ascii")
        vec.require(result.returncode == 0 and not result.stderr
                    and result.stdout == line,
                    f"{scheme}-{label}: supervisor did not return {decision} for its fixture")
        return result.stdout.split()[1].decode("ascii")

    def monitor(label, signed, checkpoint, error=None):
        _run_monitor(ctx, f"{scheme}-{label}", signed, case / "leaf.der", issuer_spki, sct_list,
                     head, proof, None if error else expected, previous=previous,
                     consistency=consistency, expected_error=error, checkpoint=checkpoint)

    def supervisor_refuse(label, signed, error):
        before = cp.read_record(state, label)
        cp.refused(ctx.checkpoint_client, ctx.env, state, signed, expected_error=error)
        vec.require(cp.read_record(state, label) == before,
                    f"{scheme}-{label}: refusal changed the durable record")

    committed_v1 = commit("commit-v1", fixture, "accept", bootstrap=True)
    monitor("commit-v1", fixture, committed_v1)

    conflict = issue(1, [log], "conflict-v1", now + 43_200)
    monitor("conflict-v1", conflict, committed_v1, "CheckpointConflict")
    supervisor_refuse("conflict-v1-supervisor", conflict, "CheckpointConflict")

    reauth = issue(3, [log], "reauth-v3")
    monitor("uncommitted-v3", reauth, committed_v1, "CheckpointRequired")

    withdrawal = issue(2, [], "withdraw-v2")
    committed_v2 = commit("withdraw-v2", withdrawal, "withdraw")
    monitor("withdrawn-v2", withdrawal, committed_v2, "PolicyWithdrawn")
    monitor("rollback-v1", fixture, committed_v2, "VersionRollback")
    supervisor_refuse("rollback-v1-supervisor", fixture, "VersionRollback")

    committed_v3 = commit("reauth-v3", reauth, "accept")
    monitor("reauth-v3", reauth, committed_v3)

    reloaded = commit("reload-v3", reauth, "accept")
    vec.require(reloaded == committed_v3,
                f"{scheme}-reload-v3: supervisor reload changed the committed checkpoint")
    monitor("reload-v3", reauth, reloaded)


def _run_scheme(ctx, openssl: str, private: Path, case: Path, now: int,
                issuer_spki: Path, authority_key: Path, authority_spki: Path,
                leaf_tbs: bytes, issuer_hash: bytes, scheme: str) -> None:
    log_key, log_spki = ct.create_log(openssl, ctx.env, private, scheme,
                                      "ecdsa" if scheme == "ecdsa_secp256r1_sha256" else "ed25519")
    log_id = ct.LOG_IDS["ecdsa" if scheme == "ecdsa_secp256r1_sha256" else "ed25519"]
    log = policy.log_entry(log_id, scheme, log_spki.read_bytes(), 0, (now + 86_400) * 1000)
    fixture = _valid_policy(openssl, ctx.env, private, authority_key, authority_spki,
                            [log], now, f"policy-{scheme}")
    timestamp = int(time.time() * 1000) - 5000
    kind = "x509" if scheme == "ed25519" else "precert"
    sct_list, target = sct_fixture(openssl, ctx.env, private, log_key, log_id, scheme,
                                   leaf_tbs, issuer_hash, timestamp, kind, f"sct-{scheme}")

    for size, index in ((1, 0), (7, 3), (17, 16)):
        entries = _tree(size, target, index, issuer_hash, leaf_tbs)
        root = merkle_hash(entries)
        path = inclusion_path(entries, index)
        vec.require(verify_inclusion(sha256_hash(b"\x00", target), index, size, path, root),
                    "independent inclusion path construction failed")
        head_time = timestamp + 2000
        head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                        head_time, size, root, f"{scheme}-positive-{size}")
        proof = inclusion_item(log_id, size, index, path)
        _run_monitor(ctx, f"{scheme}-tree-{size}", fixture, case / "leaf.der", issuer_spki,
                     sct_list, head, proof, (size, head_time, root))

    # Cross two powers of two with 7 -> 17. The SCT is appended at index 16,
    # outside the previous prefix, so the previous head may be a day old.
    entries = _tree(17, target, 16, issuer_hash, leaf_tbs)
    old_entries = entries[:7]
    old_root, root = merkle_hash(old_entries), merkle_hash(entries)
    old_size, size = 7, 17
    old_time = timestamp - 86_400_000
    head_time = timestamp + 2000
    consistency = consistency_path(entries, old_size)
    vec.require(verify_consistency(old_size, size, old_root, root, consistency),
                "independent consistency path construction failed")
    previous = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                        old_time, old_size, old_root, f"{scheme}-old-head")
    head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                    head_time, size, root, f"{scheme}-new-head")
    proof = inclusion_item(log_id, size, 16, inclusion_path(entries, 16))
    growth = consistency_item(log_id, old_size, size, consistency)
    expected = (size, head_time, root)
    _run_monitor(ctx, f"{scheme}-growth-7-17", fixture, case / "leaf.der", issuer_spki,
                 sct_list, head, proof, expected, previous=previous, consistency=growth)
    if ctx.checkpoint_client is not None:
        _durable_history(ctx, openssl, private, case, now, issuer_spki, authority_key,
                         authority_spki, scheme, fixture, log, sct_list, head, proof,
                         previous, growth, expected)

    # A prior root that already contains the SCT must not predate that SCT,
    # even if a valid consistency proof connects it to the current head.
    included = _tree(17, target, 0, issuer_hash, leaf_tbs)
    included_old_root = merkle_hash(included[:7])
    included_new_root = merkle_hash(included)
    bad_old_time = timestamp - 1
    valid_new_time = timestamp + 2000
    prior_included = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                              bad_old_time, 7, included_old_root, f"{scheme}-old-included")
    new_included = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                            valid_new_time, 17, included_new_root, f"{scheme}-new-included")
    included_path = consistency_path(included, 7)
    _run_monitor(ctx, f"{scheme}-prior-before-sct-growing", fixture, case / "leaf.der", issuer_spki,
                 sct_list, new_included, inclusion_item(log_id, 17, 0, inclusion_path(included, 0)), None,
                 previous=prior_included,
                 consistency=consistency_item(log_id, 7, 17, included_path), expected_error="InvalidTime")

    # Same-size updates can advance the timestamp, but the retained head still
    # has to postdate every SCT already in that tree.
    same = _tree(7, target, 3, issuer_hash, leaf_tbs)
    same_root = merkle_hash(same)
    same_previous = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                             bad_old_time, 7, same_root, f"{scheme}-same-old")
    same_current = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                            valid_new_time, 7, same_root, f"{scheme}-same-new")
    _run_monitor(ctx, f"{scheme}-prior-before-sct-same-size", fixture, case / "leaf.der", issuer_spki,
                 sct_list, same_current, inclusion_item(log_id, 7, 3, inclusion_path(same, 3)), None,
                 previous=same_previous, consistency=consistency_item(log_id, 7, 7, []),
                 expected_error="InvalidTime")

    later_previous = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                              valid_new_time + 1, 7, old_root, f"{scheme}-previous-not-older")
    _run_monitor(ctx, f"{scheme}-previous-not-older", fixture, case / "leaf.der", issuer_spki,
                 sct_list, head, proof, None, previous=later_previous,
                 consistency=consistency_item(log_id, 7, 17, consistency), expected_error="InvalidTime")

    # Fresh, independent negatives: authenticity, age/time bounds, log-id,
    # inclusion structure, and append-only history.
    normal = _tree(17, target, 16, issuer_hash, leaf_tbs)
    root = merkle_hash(normal)
    index = 16
    normal_path = inclusion_path(normal, index)
    head_time = timestamp + 2000
    normal_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                           head_time, 17, root, f"{scheme}-negative-base")
    normal_proof = inclusion_item(log_id, 17, index, normal_path)
    _run_monitor(ctx, f"{scheme}-wrong-log-id", fixture, case / "leaf.der", issuer_spki,
                 sct_list, sth_item(openssl, ctx.env, private, log_key, scheme, ct.LOG_IDS["other"],
                                    head_time, 17, root, f"{scheme}-wrong-id"), normal_proof, None,
                 expected_error="UnknownLog")
    bad_sig = normal_head[:-1] + bytes((normal_head[-1] ^ 1,))
    _run_monitor(ctx, f"{scheme}-wrong-sth-signature", fixture, case / "leaf.der", issuer_spki,
                 sct_list, bad_sig, normal_proof, None, expected_error="InvalidSignature")
    bad_sct = bytearray(sct_list)
    bad_sct[-1] ^= 1
    _run_monitor(ctx, f"{scheme}-wrong-sct-signature", fixture, case / "leaf.der", issuer_spki,
                 bytes(bad_sct), normal_head, normal_proof, None, expected_error="InvalidSignature")

    stale_ts = timestamp + 2000
    stale_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                          stale_ts, 17, root, f"{scheme}-stale")
    _run_monitor(ctx, f"{scheme}-stale-head", fixture, case / "leaf.der", issuer_spki,
                 sct_list, stale_head, normal_proof, None, max_age=1, expected_error="InvalidTime")
    early_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                          timestamp - 1, 17, root, f"{scheme}-earlier-than-sct")
    _run_monitor(ctx, f"{scheme}-head-before-sct", fixture, case / "leaf.der", issuer_spki,
                 sct_list, early_head, normal_proof, None, expected_error="InvalidTime")
    future_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                           int(time.time() * 1000) + 60_000, 17, root,
                           f"{scheme}-future-head")
    _run_monitor(ctx, f"{scheme}-future-head", fixture, case / "leaf.der", issuer_spki,
                 sct_list, future_head, normal_proof, None, expected_error="InvalidTime")

    _run_monitor(ctx, f"{scheme}-wrong-index", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, inclusion_item(log_id, 17, 17, normal_path), None,
                 expected_error="InvalidProof")
    wrong_path = list(normal_path)
    wrong_path[0] = bytes((wrong_path[0][0] ^ 1,)) + wrong_path[0][1:]
    _run_monitor(ctx, f"{scheme}-wrong-inclusion-path", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, inclusion_item(log_id, 17, index, wrong_path), None,
                 expected_error="InvalidProof")
    _run_monitor(ctx, f"{scheme}-missing-inclusion", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, b"", None, expected_error="InvalidInput")
    _run_monitor(ctx, f"{scheme}-extra-inclusion-bytes", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof + b"\x00", None, expected_error="InvalidProof")

    prev_root = merkle_hash(normal[:7])
    prev_time = timestamp - 86_400_000
    prev_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                         prev_time, 7, prev_root, f"{scheme}-missing-consistency-head")
    _run_monitor(ctx, f"{scheme}-missing-consistency", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, previous=prev_head, consistency=b"",
                 expected_error="InvalidInput")

    forked = list(normal[:7])
    forked[0] = _dummy_entry(999, issuer_hash, leaf_tbs)
    fork_head = sth_item(openssl, ctx.env, private, log_key, scheme, log_id,
                         prev_time, 7, merkle_hash(forked), f"{scheme}-fork-head")
    _run_monitor(ctx, f"{scheme}-inconsistent-history", fixture, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, previous=fork_head,
                 consistency=consistency_item(log_id, 7, 17, consistency_path(normal, 7)),
                 expected_error="InvalidProof")

    # Each artifact shares the same log pin and payload shape, but these lists
    # must fail before any proof result can be trusted.
    stranger, _stranger_spki = policy.create_authority(openssl, ctx.env, private, "ML-DSA-65",
                                                       stem=f"untrusted-{scheme}")
    untrusted = _valid_policy(openssl, ctx.env, private, authority_key, authority_spki,
                              [log], now, f"untrusted-list-{scheme}", signer=stranger)
    _run_monitor(ctx, f"{scheme}-untrusted-list", untrusted, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, expected_error="BadSignature")
    expired = _valid_policy(openssl, ctx.env, private, authority_key, authority_spki,
                            [log], now, f"expired-list-{scheme}", expires=now - 1)
    _run_monitor(ctx, f"{scheme}-expired-list", expired, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, expected_error="Expired")

    # Both SCT and current STH timestamps are required to fall inside the
    # signed per-log interval. Exercise the two half-open boundaries separately.
    sct_only = dict(log, valid_from_ms=timestamp + 1)
    sct_outside = _valid_policy(openssl, ctx.env, private, authority_key, authority_spki,
                                [sct_only], now, f"sct-window-{scheme}")
    _run_monitor(ctx, f"{scheme}-sct-outside-log-window", sct_outside, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, expected_error="InvalidTime")
    head_only = dict(log, valid_until_ms=head_time)
    head_outside = _valid_policy(openssl, ctx.env, private, authority_key, authority_spki,
                                 [head_only], now, f"sth-window-{scheme}")
    _run_monitor(ctx, f"{scheme}-sth-outside-log-window", head_outside, case / "leaf.der", issuer_spki,
                 sct_list, normal_head, normal_proof, None, expected_error="InvalidTime")


def execute(args: argparse.Namespace, work: Path) -> list[str]:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
           "HOME": str(work), "OPENSSL_CONF": os.devnull}
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    openssl = vec.resolve_executable(args.openssl, "openssl")
    client = vec.resolve_executable(args.client, "monitor client")
    qemu = vec.resolve_executable(args.qemu, "qemu") if args.qemu else None
    version = vec.openssl_text(openssl, env, work, "version").strip()
    vec.require(vec.OPENSSL_VERSION.match(version) is not None,
                "CT monitor fixtures require OpenSSL 3.5.x or 4.x")
    native = (Path(vec.resolve_executable(args.checkpoint_client, "checkpoint client"))
              if args.checkpoint_client else None)
    ctx = SimpleNamespace(env=env, client=client, runner=[qemu] if qemu else [],
                          checkpoint_client=native, work=work, successes=0, refusals=0)

    def live(private: Path, case: Path, now: int) -> None:
        issuer_pem = private / "issuer-public.pem"
        issuer_spki = private / "issuer-spki.der"
        vec.run((openssl, "x509", "-in", private / "ca.pem", "-pubkey", "-noout",
                 "-out", issuer_pem), cwd=private, env=env)
        vec.run((openssl, "pkey", "-pubin", "-in", issuer_pem, "-outform", "DER",
                 "-out", issuer_spki), cwd=private, env=env)
        issuer_hash = hashlib.sha256(issuer_spki.read_bytes()).digest()
        leaf = (case / "leaf.der").read_bytes()
        tbs = ct.certificate_tbs(leaf)
        authority_key, authority_spki = policy.create_authority(openssl, env, private, "ML-DSA-65",
                                                                stem="monitor-authority")
        for scheme in ("ed25519", "ecdsa_secp256r1_sha256"):
            _run_scheme(ctx, openssl, private, case, now, issuer_spki,
                        authority_key, authority_spki, tbs, issuer_hash, scheme)

    vec.mint_issuer(openssl, env, work, "ct-monitor-leaf", "ED25519",
                    leaf_kind="ML-DSA-65", live_check=live)
    counts = (14, 46) if native else (8, 38)
    vec.require((ctx.successes, ctx.refusals) == counts, "incomplete monitor cases")
    lifecycle = "durable checkpoint exercised" if native else "durable checkpoint skipped"
    return [version.split(" (")[0][:60],
            f"PASS CT monitor: {ctx.successes} accepted, {ctx.refusals} refused; "
            f"both log schemes, RFC 9162 inclusion/consistency, time and policy checks, {lifecycle}"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--client", required=True, help="built armor_ct_monitor_main executable")
    parser.add_argument("--checkpoint-client", help="native Linux armor_ct_checkpoint_linux executable")
    parser.add_argument("--qemu", help="optional runner for a cross-compiled client")
    args = parser.parse_args()
    if args.checkpoint_client and sys.platform != "linux":
        parser.error("--checkpoint-client requires a Linux host")
    os.umask(0o077)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="ct-monitor-", dir=SCRATCH) as tmp:
            work = Path(tmp)
            work.chmod(0o700)
            for line in execute(args, work):
                print(line, flush=True)
        return 0
    except (vec.HarnessFailure, OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, vec.HarnessFailure) else type(exc).__name__
        print(f"FAIL CT monitor: {reason}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL CT monitor: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
