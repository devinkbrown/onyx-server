#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check Armor s_client against the durable decisions from two CT authority changes."""
from dataclasses import replace
import argparse
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import armor_ct_authority_rotation as rotation
import armor_ct_checkpoint_interop as disk
import armor_ct_log_list as policy
import armor_ct_v2_interop as ct
import armor_quic_status_interop as vec


def committed(state, fixture):
    record = disk.check_record(state, fixture, fixture.authority_path, "localhost",
                               state.name, min_logs=2)
    # The supervisor provisions the pin independently and supplies the
    # checkpoint it read back from the committed record on every connection.
    version = int.from_bytes(record[73:81], "big")
    return replace(fixture, checkpoint=f"{version}:{record[81:113].hex()}")


def transition(ctx, private, state, current, successor, decision):
    retained = private / f"{state.name}.backup"
    retained.write_bytes(disk.read_record(state, state.name))
    retained.chmod(0o600)
    fresh = disk.state_directory(private, f"after-{state.name}")
    result = rotation.replace_authority(
        ctx.client, ctx.env, fresh, authority=successor.authority_path,
        old_authority=current.authority_path, restore_record=retained,
        list_path=successor.list_path, min_logs=2,
    )
    expected = f"{decision} {current.checkpoint}\n".encode("ascii")
    vec.require(result.returncode == 0 and result.stdout == expected and not result.stderr,
                f"{state.name}: replacement failed or changed the decision")
    disk.accepted(ctx.client, ctx.env, fresh, successor, min_logs=2, decision=decision)
    return fresh, committed(fresh, successor)


def exercise(ctx, private, case, now):
    ca = case / "ca.pem"
    ca.write_bytes((private / "ca.pem").read_bytes())
    vec.openssl_text(ctx.openssl, ctx.env, private, "pkey", "-in", "ca.key", "-pubout",
                     "-outform", "DER", "-out", "issuer.der")
    issuer = hashlib.sha256((private / "issuer.der").read_bytes()).digest()
    tbs = ct.certificate_tbs((case / "leaf.der").read_bytes())
    logs, timestamps = [], []
    for scheme, name in (("ed25519", "ed25519"), ("ecdsa_secp256r1_sha256", "ecdsa")):
        key, _, log = policy._make_tls_log(ctx.openssl, ctx.env, private, name, scheme, now)
        logs.append(log)
        timestamps.append(ct.create_sct(
            ctx.openssl, ctx.env, private, stem=f"sct-{name}", log_id=ct.LOG_IDS[name],
            scheme=name, key_path=key, tbs_der=tbs, issuer_hash=issuer, entry="x509",
            timestamp_ms=now * 1000,
        ))
    both = ct.trans_item_list(timestamps)
    single = ct.trans_item_list(timestamps[:1])

    for algorithm in disk.AUTHORITY_ALGORITHMS:
        def issue(owner, version, entries):
            key, pin = authorities[owner]
            return disk.issue_fixture(
                ctx.openssl, ctx.env, private, key, pin, algorithm,
                f"{algorithm}-{owner}-{version}", version, entries, now, quorum=len(entries),
            )

        def no_dial(label, fixture, error):
            policy._run_no_dial_case(ctx, ctx.armor, ca, f"{algorithm}-{label}",
                                     fixture, min_logs=2, expect_error=error)

        def handshake(label, fixture, evidence, error=None):
            policy._run_tls_case(ctx, private, case, ctx.armor, f"{algorithm}-{label}",
                                 fixture, evidence, error is None, min_logs=2, expect_error=error)

        authorities = {
            owner: policy.create_authority(ctx.openssl, ctx.env, private, algorithm,
                                           stem=f"{algorithm}-{owner}")
            for owner in ("first", "second", "third")
        }
        state = disk.state_directory(private, algorithm)
        initial = issue("first", 1, logs)
        disk.accepted(ctx.client, ctx.env, state, initial, min_logs=2, bootstrap=True)
        current = committed(state, initial)
        handshake("before", current, both)

        state, active = transition(ctx, private, state, current, issue("second", 1, logs), "accept")
        handshake("after", active, both)
        handshake("one-log", active, single, "InsufficientScts")
        no_dial("retired-key", replace(active, list_path=initial.list_path), "BadSignature")

        withdrawn = issue("second", 2, [])
        disk.accepted(ctx.client, ctx.env, state, withdrawn, min_logs=2, decision="withdraw")
        floor = committed(state, withdrawn)
        no_dial("withdrawn", floor, "PolicyWithdrawn")
        state, stopped = transition(ctx, private, state, floor, issue("third", 2, []), "withdraw")
        no_dial("still-withdrawn", stopped, "PolicyWithdrawn")
        earlier = issue("third", 1, logs)
        no_dial("older-list", replace(stopped, list_path=earlier.list_path), "VersionRollback")

        resumed = issue("third", 3, logs)
        disk.accepted(ctx.client, ctx.env, state, resumed, min_logs=2)
        handshake("reopened", committed(state, resumed), both)
        print(f"PASS {algorithm} 2 replacements, 3 TLS accepts, 1 TLS refusal, 4 pre-dial refusals",
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--client", required=True, help="Linux CT checkpoint executable")
    parser.add_argument("--armor", required=True, help="Armor CLI executable")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.umask(0o077)
    env = {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C", "OPENSSL_CONF": os.devnull}
    for name in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if name in os.environ:
            env[name] = os.environ[name]
    ctx = SimpleNamespace(env=env, runner=[], openssl=vec.resolve_executable(args.openssl, "OpenSSL"),
                          client=Path(vec.resolve_executable(args.client, "CT checkpoint tool")),
                          armor=Path(vec.resolve_executable(args.armor, "Armor")))
    vec.SCRATCH.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ct-rotation-tls-", dir=vec.SCRATCH.resolve()) as directory:
        work = Path(directory)
        version = vec.openssl_text(ctx.openssl, env, work, "version").strip()
        vec.require(vec.OPENSSL_VERSION.match(version) is not None, "OpenSSL 3.5 or 4 required")
        print(version.split(" (")[0], flush=True)
        vec.mint_issuer(ctx.openssl, env, work, "ct-transition", "ED25519",
                        live_check=lambda *args: exercise(ctx, *args))


if __name__ == "__main__":
    try:
        main()
    except (vec.HarnessFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        detail = str(exc) if isinstance(exc, vec.HarnessFailure) else type(exc).__name__
        sys.exit(f"FAIL CT authority TLS interop: {detail}")
