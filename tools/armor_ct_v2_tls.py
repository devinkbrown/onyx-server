#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify CT v2 over authenticated TLS 1.3 with three independent SCT sources."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
import signal
import ssl
import sys
import tempfile
import types

import armor_ct_v2_interop as ct
import armor_quic_status_interop as vec
import armor_tls_status_interop as tls


def serverinfo(private, info):
    # OpenSSL SERVERINFOV2 includes a u32 context. Request in ClientHello,
    # respond in the TLS 1.3 leaf CertificateEntry.
    context = 0x0080 | 0x0020 | 0x1000
    extension = context.to_bytes(4, "big") + b"\x00\x34" + len(info).to_bytes(2, "big") + info
    name = b"SERVERINFOV2 FOR transparency_info"
    (private / "serverinfo.pem").write_bytes(
        b"-----BEGIN " + name + b"-----\n" + base64.encodebytes(extension) + b"-----END " + name + b"-----\n"
    )


def run_matrix(ctx, private, case, now):
    def openssl(*args):
        return vec.openssl_text(ctx.openssl, ctx.env, private, *args)

    openssl("pkey", "-in", "ca.key", "-pubout", "-outform", "DER", "-out", "issuer.der")
    issuer_hash = hashlib.sha256((private / "issuer.der").read_bytes()).digest()
    names = ("ecdsa", "ed25519", "other")
    keys = {
        name: ct.create_log(ctx.openssl, ctx.env, private, name, "ecdsa" if not i else "ed25519")
        for i, name in enumerate(names)
    }
    leaf = (case / "leaf.der").read_bytes()
    original_tbs = ct.certificate_tbs(leaf)
    good = (case / "good.der").read_bytes()

    def signed(label, name, entry, cert):
        tbs = original_tbs if entry == "precert" else ct.certificate_tbs(cert)
        item = ct.create_sct(ctx.openssl, ctx.env, private, stem=label, log_id=ct.LOG_IDS[name],
                             scheme="ecdsa" if name == "ecdsa" else "ed25519",
                             key_path=keys[name][0], tbs_der=tbs,
                             issuer_hash=issuer_hash, entry=entry, timestamp_ms=now * 1000)
        return ct.trans_item_list([item])

    def trial(label, cert, staple, info, threshold, error):
        (case / "leaf.der").write_bytes(cert)
        (private / "leaf.pem").write_text(ssl.DER_cert_to_PEM_cert(cert), encoding="ascii")
        response = case / "current.der"
        response.write_bytes(staple)
        if info is not None:
            serverinfo(private, info)
        verify = openssl("verify", "-CAfile", "ca.pem", "-verify_hostname", "localhost", "leaf.pem")
        vec.require("leaf.pem: OK" in verify, "peer leaf did not verify")
        checked = openssl("ocsp", "-issuer", "ca.pem", "-cert", "leaf.pem", "-respin", response,
                          "-CAfile", "ca.pem", "-verify_other", "ca.pem", "-no_nonce")
        vec.require("Response verify OK" in checked and "leaf.pem: good" in checked,
                    "peer staple did not verify")
        ctx.cases = [(label, "current.der", error, 10)]
        args = [str(threshold), *(str(keys[name][1]) for name in names)]
        try:
            passed = tls.run_case(ctx, private, case, now, "13", 0x0807, *ctx.cases[0],
                                  ct_args=args, ct_info=info, ct_http=ctx.http_fetch)
        except vec.HarnessFailure as exc:
            raise vec.HarnessFailure(f"{label}: {exc}") from None
        vec.require(passed == (error is None), "wrong trial result")
        print(f"PASS {label} quorum={threshold} outcome={error or 'accepted'}", flush=True)

    tls_one = signed("issued", "ecdsa", "x509", leaf)
    trial("certificate-entry", leaf, good, tls_one, 1, None)
    trial("no-evidence", leaf, good, None, 1, "InsufficientScts")
    trial("one-log", leaf, good, tls_one, 2, "InsufficientScts")
    if ctx.only_tls:
        return

    import armor_ct_v2_carriers as carriers
    embedded = signed("embedded", "ecdsa", "precert", leaf)
    mixed = carriers.embed_leaf(ctx.openssl, ctx.env, private, leaf, embedded)
    trial("embedded", mixed, good, None, 1, None)
    trial("empty-tls-extension", mixed, good, b"", 1, None)
    ocsp_one = signed("stapled", "ed25519", "x509", leaf)
    staple = carriers.embed_status(ctx.openssl, ctx.env, private, good, ocsp_one)
    trial("stapled", leaf, staple, None, 1, None)
    ocsp_mixed = signed("mixed-stapled", "ed25519", "x509", mixed)
    enriched = carriers.embed_status(ctx.openssl, ctx.env, private, good, ocsp_mixed)
    tls_mixed = signed("mixed-entry", "other", "x509", mixed)
    trial("three-logs", mixed, enriched, tls_mixed, 3, None)
    trial("duplicate-log", mixed, enriched, embedded, 3, "InsufficientScts")
    trial("changed-tbs", mixed, enriched, tls_one, 2, "BadSct")
    trial("ocsp-changed-tbs", mixed, staple, tls_mixed, 2, "BadSct")
    trial("missing-staple-log", mixed, good, tls_mixed, 3, "InsufficientScts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe", "ReleaseFast"), default="Debug")
    parser.add_argument("--qemu")
    parser.add_argument("--only-tls", action="store_true")
    parser.add_argument("--http-fetch", action="store_true",
                        help="run the same CT v2 matrix through daemon http_fetch.getAtAddress")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    openssl = vec.resolve_executable(args.openssl, "openssl")
    zig = vec.resolve_executable(args.zig, "zig")
    qemu = vec.resolve_executable(args.qemu, "qemu") if args.qemu else None
    os.umask(0o077)
    vec.SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ct-tls-", dir=vec.SCRATCH) as tmp:
        work = Path(tmp)
        env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
               "HOME": os.environ.get("HOME", tmp), "OPENSSL_CONF": os.devnull}
        for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
            if key in os.environ:
                env[key] = os.environ[key]
        version = vec.openssl_text(openssl, env, work, "version").strip()
        vec.require(vec.OPENSSL_VERSION.match(version) is not None, "requires OpenSSL 3.5 or 4")
        client = tls.build_client(zig, args.optimize, qemu, work, env)
        ctx = types.SimpleNamespace(openssl=openssl, env=env, client=client, runner=[qemu] if qemu else [],
                                    only_tls=args.only_tls, http_fetch=args.http_fetch,
                                    expect_serial_filter=False)
        vec.mint_issuer(openssl, env, work, "ed25519", "ED25519", leaf_kind="ML-DSA-65",
                        live_check=lambda private, case, now: run_matrix(ctx, private, case, now))
        summary = f"PASS {version.split(' (')[0]} TLS 1.3, group 4588, ML-DSA-65 proof, Ed25519 issuer"
        print(summary + (", http_fetch" if args.http_fetch else ""))


if __name__ == "__main__":
    try:
        main()
    except (vec.HarnessFailure, OSError, ValueError) as exc:
        sys.exit(f"FAIL CT v2 TLS: {exc if isinstance(exc, vec.HarnessFailure) else type(exc).__name__}")
