#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise signed CT log changes offline and during HTTPS on loopback."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import types

import armor_ct_log_list as lists
import armor_ct_v2_interop as ct
import armor_ct_v2_tls as carriers
import armor_quic_status_interop as vec
import armor_tls_status_interop as tls


def check_decision(ctx, work, fixture, previous, error=None, *, floor=1):
    command = [*ctx.runner, ctx.armor, "ct-list", "-name", "localhost",
               "-ct-list", fixture.list_path, "-ct-authority", fixture.authority_path,
               "-ct-min-logs", str(floor)]
    if previous is None:
        command.append("-bootstrap")
    else:
        command.extend(["-ct-checkpoint", previous.checkpoint])
    result = subprocess.run(command, env=ctx.env, cwd=work, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if error:
        vec.require(result.returncode == 1 and not result.stdout and
                    result.stderr == f"armor ct-list: {error}\n".encode(),
                    f"expected clean offline refusal: {error}")
        return
    vec.require(result.returncode == 0 and not result.stderr and result.stdout.count(b"\n") == 1
                and len(result.stdout) < 512, "unexpected offline decision output")
    policy = fixture.payload
    expected = {"decision": "accept" if policy["logs"] else "withdraw",
                "checkpoint": fixture.checkpoint, "logs": len(policy["logs"]),
                "min_distinct_logs": policy["min_distinct_logs"], "expires": policy["expires"]}
    vec.require(json.loads(result.stdout) == expected, "offline checkpoint or decision mismatch")


def issue_lists(ctx, private, now, alg, old_log, new_log):
    key, pin = lists.create_authority(ctx.openssl, ctx.env, private, alg, stem=f"pin-{alg}")

    def issue(label, version, logs, *, start=now - 60, end=now + 3600):
        payload = lists.policy_payload(version, logs, len(logs), start, end)
        return lists.write_signed_policy(ctx.openssl, ctx.env, private, key, pin, alg, payload,
                                         stem=f"{alg}-{label}")

    first = issue("initial", 1, [old_log])
    repeat = issue("reissued", 1, [old_log])
    conflict = issue("conflict", 1, [new_log])
    removed = issue("withdrawal", 2, [])
    replacement = issue("replacement", 3, [new_log])
    vec.require(first.checkpoint == repeat.checkpoint and first.checkpoint != conflict.checkpoint,
                "invalid reissue or conflict fixture")
    check_decision(ctx, private, first, None)
    check_decision(ctx, private, repeat, first)
    check_decision(ctx, private, conflict, first, "CheckpointConflict")
    check_decision(ctx, private, removed, first, floor=2)
    check_decision(ctx, private, first, removed, "VersionRollback")
    check_decision(ctx, private, replacement, removed)
    check_decision(ctx, private, issue("future", 4, [old_log], start=now + 1800), replacement, "NotYetValid")
    check_decision(ctx, private, issue("old", 4, [old_log], end=now), replacement, "Expired")
    check_decision(ctx, private, replacement, removed, "InvalidPayload", floor=2)
    return [str(pin), *(str(f.list_path) for f in (first, repeat, conflict, removed, replacement))]


def run_matrix(ctx, private, case, now):
    vec.openssl_text(ctx.openssl, ctx.env, private, "pkey", "-in", "ca.key",
                     "-pubout", "-outform", "DER", "-out", "issuer.der")
    issuer_hash = hashlib.sha256((private / "issuer.der").read_bytes()).digest()
    tbs = ct.certificate_tbs((case / "leaf.der").read_bytes())

    def create(name, scheme):
        key, spki = ct.create_log(ctx.openssl, ctx.env, private, name, name)
        log = lists.log_entry(ct.LOG_IDS[name], scheme, spki.read_bytes(),
                              (now - 60) * 1000, (now + 3600) * 1000)
        item = ct.create_sct(ctx.openssl, ctx.env, private, stem=f"sct-{name}", log_id=ct.LOG_IDS[name],
                             scheme=name, key_path=key, tbs_der=tbs, issuer_hash=issuer_hash,
                             entry="x509", timestamp_ms=now * 1000)
        return log, ct.trans_item_list([item])

    old, old_sct = create("ed25519", "ed25519")
    new, new_sct = create("ecdsa", "ecdsa_secp256r1_sha256")
    for algorithm in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        args = issue_lists(ctx, private, now, algorithm, old, new)
        print(f"PASS {algorithm} 9 offline checkpoint decisions", flush=True)
        for label, info, error in (("new", new_sct, None), ("old", old_sct, "InsufficientScts"),
                                   ("absent", None, "InsufficientScts")):
            if info is not None:
                carriers.serverinfo(private, info)
            ctx.cases = [(f"managed-{algorithm}-{label}", "good.der", error, 0)]
            passed = tls.run_case(ctx, private, case, now, "13", 0x0807, *ctx.cases[0],
                                  ct_args=args, ct_info=info, ct_http=True)
            vec.require(passed == (error is None), "unexpected HTTP result")
            print(f"PASS {algorithm} restart and HTTPS log={label}, outcome={error or 'accepted'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--armor", required=True)
    build = parser.add_mutually_exclusive_group(required=True)
    build.add_argument("--client", help="built tools/armor_ct_list_fetch.zig")
    build.add_argument("--zig", help="build an isolated ReleaseSafe HTTP client")
    parser.add_argument("--qemu", help="runner for both ARM64 executables")
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath), "OPENSSL_CONF": os.devnull}
    for key in ("HOME", "TMPDIR", "ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR",
                "LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    ctx = types.SimpleNamespace(openssl=vec.resolve_executable(args.openssl, "openssl"),
                                armor=vec.resolve_executable(args.armor, "armor"),
                                client=vec.resolve_executable(args.client, "client") if args.client else None, env=env,
                                runner=[vec.resolve_executable(args.qemu, "qemu")] if args.qemu else [],
                                expect_serial_filter=False)
    vec.SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ct-updates-", dir=vec.SCRATCH) as tmp:
        work = Path(tmp)
        version = vec.openssl_text(ctx.openssl, env, work, "version").strip()
        vec.require(vec.OPENSSL_VERSION.match(version) is not None, "requires OpenSSL 3.5 or 4")
        if args.zig:
            zig = vec.resolve_executable(args.zig, "zig")
            target = ["-target", "aarch64-linux-musl"] if args.qemu else []
            ctx.client = work / "client"
            vec.run([zig, "build-exe", *target, "-OReleaseSafe", "--dep", "onyx_server",
                     "-Mroot=tools/armor_ct_list_fetch.zig", *target, "-OReleaseSafe",
                     "-Monyx_server=src/root.zig", f"-femit-bin={ctx.client}"],
                    cwd=vec.ROOT, env=env, timeout=900)
        vec.mint_issuer(ctx.openssl, env, work, "ed25519", "ED25519", leaf_kind="ML-DSA-65",
                        live_check=lambda private, case, now: run_matrix(ctx, private, case, now))
        print(f"PASS {version.split(' (')[0]} managed CT, 27 offline decisions and 9 HTTPS handshakes")


if __name__ == "__main__":
    try:
        main()
    except (vec.HarnessFailure, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL CT rotation: {exc if isinstance(exc, vec.HarnessFailure) else type(exc).__name__}")
