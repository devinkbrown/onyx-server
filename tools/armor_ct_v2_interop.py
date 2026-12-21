#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independently encode RFC 9162 CT v2 SCTs and verify them with the Zig module."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_quic_status_interop as vec  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / ".zig-cache" / "rmap-quic-proof"
MAX_SCT_LIST = 65_535
EXTENSIONS = bytes.fromhex("700100026f6b70020003637432")

# These are DER OBJECT IDENTIFIER value bytes, not complete DER OID TLVs.
LOG_IDS = {
    "ecdsa": bytes.fromhex("2b06010401d679020403"),
    "ed25519": bytes.fromhex("2b06010401d679020404"),
    "other": bytes.fromhex("2b06010401d679020405"),
}


def u24(value: int) -> bytes:
    vec.require(0 <= value < 1 << 24, "generated CT vector exceeds u24 length")
    return value.to_bytes(3, "big")


def der_element(data: bytes, offset: int) -> tuple[int, int, int]:
    vec.require(offset + 2 <= len(data), "certificate DER element is truncated")
    tag = data[offset]
    first = data[offset + 1]
    if first < 0x80:
        length, header = first, 2
    else:
        count = first & 0x7F
        vec.require(0 < count <= 4 and offset + 2 + count <= len(data),
                    "certificate DER length is unsupported or truncated")
        encoded = data[offset + 2:offset + 2 + count]
        vec.require(encoded[0] != 0, "certificate DER length is not minimally encoded")
        length, header = int.from_bytes(encoded, "big"), 2 + count
        vec.require(length >= 0x80, "certificate DER length is not minimally encoded")
    end = offset + header + length
    vec.require(end <= len(data), "certificate DER element exceeds its input")
    return tag, offset, end


def certificate_tbs(cert_der: bytes) -> bytes:
    tag, start, end = der_element(cert_der, 0)
    vec.require(tag == 0x30 and end == len(cert_der), "certificate DER outer sequence is malformed")
    tag, tbs_start, tbs_end = der_element(cert_der, start + 2 if cert_der[1] < 0x80 else
                                        start + 2 + (cert_der[1] & 0x7F))
    vec.require(tag == 0x30 and tbs_end <= end, "certificate DER has no TBSCertificate sequence")
    return cert_der[tbs_start:tbs_end]


def create_sct(openssl: str, env: dict[str, str], work: Path, *, stem: str,
               log_id: bytes, scheme: str, key_path: Path, tbs_der: bytes,
               issuer_hash: bytes, entry: str, timestamp_ms: int,
               extensions: bytes = EXTENSIONS) -> bytes:
    vec.require(2 <= len(log_id) <= 127, "test LogID must use a bounded DER OID value")
    vec.require(len(issuer_hash) == 32, "issuer SPKI hash must be SHA-256")
    vec.require(0 <= timestamp_ms < 1 << 64, "test SCT timestamp is outside u64")
    vec.require(len(extensions) <= 0xFFFF, "SCT extensions exceed u16")

    if entry == "x509":
        item_type, signed_type = 0x0102, 0x0100
        signed_entry = b"\x20" + issuer_hash + u24(len(tbs_der)) + tbs_der
    elif entry == "precert":
        item_type, signed_type = 0x0103, 0x0101
        signed_entry = b"\x20" + issuer_hash + u24(len(tbs_der)) + tbs_der
    else:
        raise ValueError("unsupported test entry type")

    signed = (signed_type.to_bytes(2, "big") + timestamp_ms.to_bytes(8, "big") +
              signed_entry + len(extensions).to_bytes(2, "big") + extensions)
    message_path = work / f"{stem}.signed"
    signature_path = work / f"{stem}.sig"
    message_path.write_bytes(signed)
    if scheme == "ecdsa":
        vec.run((openssl, "dgst", "-sha256", "-sign", key_path, "-out", signature_path, message_path),
                cwd=work, env=env)
    elif scheme == "ed25519":
        vec.run((openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key_path,
                 "-in", message_path, "-out", signature_path), cwd=work, env=env)
    else:
        raise ValueError("unsupported test signature scheme")
    signature = signature_path.read_bytes()
    vec.require(0 < len(signature) <= 0xFFFF, "OpenSSL returned an invalid SCT signature length")

    item = (item_type.to_bytes(2, "big") + bytes((len(log_id),)) + log_id +
            timestamp_ms.to_bytes(8, "big") + len(extensions).to_bytes(2, "big") +
            extensions + len(signature).to_bytes(2, "big") + signature)
    vec.require(len(item) <= 0xFFFF, "serialized CT v2 TransItem exceeds u16")
    return len(item).to_bytes(2, "big") + item


def trans_item_list(items: list[bytes]) -> bytes:
    body = b"".join(items)
    vec.require(len(body) <= MAX_SCT_LIST, "CT v2 TransItemList exceeds its u16 outer length")
    return len(body).to_bytes(2, "big") + body


def create_log(openssl: str, env: dict[str, str], work: Path, name: str, scheme: str) -> tuple[Path, Path]:
    key = work / f"log-{name}.key"
    spki = work / f"log-{name}.spki.der"
    if scheme == "ecdsa":
        vec.run((openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                 "-out", key), cwd=work, env=env)
    elif scheme == "ed25519":
        vec.run((openssl, "genpkey", "-algorithm", "ED25519", "-out", key), cwd=work, env=env)
    else:
        raise ValueError("unsupported test signature scheme")
    vec.run((openssl, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", spki),
            cwd=work, env=env)
    return key, spki


def build_verifier(zig: str, optimize: str, qemu: str | None, work: Path,
                   env: dict[str, str]) -> Path:
    target = ["-target", "aarch64-linux-musl"] if qemu else []
    command = [zig, "build-exe", *target, f"-O{optimize}", "--dep", "onyx_server",
               "-Mroot=tools/armor_ct_v2.zig", *target, f"-O{optimize}",
               "-Monyx_server=src/root.zig", f"-femit-bin={work / 'armor-ct-v2'}"]
    vec.run(command, cwd=ROOT, env=env, timeout=900)
    return work / "armor-ct-v2"


def verify_case(ctx, label: str, items: list[bytes], now_ms: int, quorum: int,
                pins: list[tuple[bytes, str, Path]], expected_count: int | None,
                expected_error: str | None, carrier: str = "tls") -> None:
    path = ctx.work / f"{label}.sct-list"
    path.write_bytes(trans_item_list(items))
    command = [*ctx.runner, str(ctx.verifier), str(ctx.leaf_path), str(ctx.issuer_spki_path),
               str(path), str(now_ms), str(quorum), carrier]
    for log_id, scheme, spki in pins:
        command.extend((log_id.hex(), scheme, str(spki)))
    try:
        result = subprocess.run(command, cwd=ctx.work, env=ctx.env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise vec.HarnessFailure(f"{label}: Zig CT v2 verifier did not finish within its bound") from None
    if expected_error is not None:
        expected = f"REFUSED {expected_error}\n".encode("ascii")
        vec.require(result.returncode == 2 and result.stdout == expected,
                    f"{label}: verifier did not report {expected_error}")
    else:
        expected = f"OK {expected_count}\n".encode("ascii")
        vec.require(result.returncode == 0 and result.stdout == expected,
                    f"{label}: verifier did not accept the expected distinct-log count")


def execute(args, work: Path) -> list[str]:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
           "HOME": os.environ.get("HOME", str(work)), "OPENSSL_CONF": os.devnull}
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    openssl = vec.resolve_executable(args.openssl, "openssl")
    zig = vec.resolve_executable(args.zig, "zig")
    qemu = vec.resolve_executable(args.qemu, "qemu") if args.qemu else None
    version_line = vec.openssl_text(openssl, env, work, "version").strip()
    vec.require(vec.OPENSSL_VERSION.match(version_line) is not None,
                "CT v2 fixture requires OpenSSL 3.5.x or 4.x")

    _issuer_dir, issuer_der, leaf_der, private_keys = vec.mint_issuer(
        openssl, env, work, "issued-leaf", "ML-DSA-65", leaf_kind="ML-DSA-65"
    )
    del private_keys
    issuer_path = work / "issuer.der"
    issuer_path.write_bytes(issuer_der)
    leaf_path = work / "leaf.der"
    leaf_path.write_bytes(leaf_der)
    issuer_pem_path = work / "issuer-public.pem"
    issuer_spki_path = work / "issuer-spki.der"
    vec.run((openssl, "x509", "-inform", "DER", "-in", issuer_path,
             "-pubkey", "-noout", "-out", issuer_pem_path), cwd=work, env=env)
    vec.run((openssl, "pkey", "-pubin", "-in", issuer_pem_path, "-outform", "DER",
             "-out", issuer_spki_path), cwd=work, env=env)
    issuer_hash = hashlib.sha256(issuer_spki_path.read_bytes()).digest()
    tbs_der = certificate_tbs(leaf_der)

    ecdsa_key, ecdsa_spki = create_log(openssl, env, work, "ecdsa", "ecdsa")
    ed_key, ed_spki = create_log(openssl, env, work, "ed25519", "ed25519")
    other_key, other_spki = create_log(openssl, env, work, "other", "ecdsa")
    log_pins = [
        (LOG_IDS["ecdsa"], "ecdsa", ecdsa_spki),
        (LOG_IDS["ed25519"], "ed25519", ed_spki),
    ]
    verifier = build_verifier(zig, args.optimize, qemu, work, env)
    ctx = types.SimpleNamespace(
        env=env,
        leaf_path=leaf_path,
        issuer_spki_path=issuer_spki_path,
        verifier=verifier,
        runner=[qemu] if qemu else [],
        work=work,
    )
    now_ms = int(time.time() * 1000)
    ts1, ts2, ts3 = now_ms - 5000, now_ms - 4000, now_ms - 3000

    def sct(name: str, log_id: bytes, scheme: str, key: Path, entry: str, timestamp: int) -> bytes:
        return create_sct(openssl, env, work, stem=name, log_id=log_id, scheme=scheme,
                          key_path=key, tbs_der=tbs_der,
                          issuer_hash=issuer_hash, entry=entry, timestamp_ms=timestamp)

    x509_ecdsa = sct("valid-x509-ecdsa", LOG_IDS["ecdsa"], "ecdsa", ecdsa_key, "x509", ts1)
    precert_ed = sct("valid-precert-ed25519", LOG_IDS["ed25519"], "ed25519", ed_key,
                     "precert", ts2)
    x509_ed = sct("mixed-x509-ed25519", LOG_IDS["ed25519"], "ed25519", ed_key, "x509", ts3)
    duplicate_log = sct("duplicate-log-precert", LOG_IDS["ecdsa"], "ecdsa", ecdsa_key,
                        "precert", ts2)
    unpinned = sct("unpinned-x509", LOG_IDS["other"], "ecdsa", other_key, "x509", ts1)

    verify_case(ctx, "x509-ecdsa", [x509_ecdsa], now_ms, 1, [log_pins[0]], 1, None)
    verify_case(ctx, "precert-ed25519", [precert_ed], now_ms, 1, [log_pins[1]], 1, None)
    verify_case(ctx, "mixed-distinct-quorum", [x509_ecdsa, precert_ed], now_ms, 2, log_pins, 2, None)
    verify_case(ctx, "duplicate-log-quorum", [x509_ecdsa, duplicate_log], now_ms, 2,
                log_pins, None, "InsufficientLogs")
    bad_signature = bytearray(x509_ecdsa)
    bad_signature[-1] ^= 1
    verify_case(ctx, "bad-signature", [bytes(bad_signature)], now_ms, 1,
                [log_pins[0]], None, "InvalidSct")
    verify_case(ctx, "unpinned-log", [unpinned], now_ms, 1, [log_pins[0]], None, "InsufficientLogs")
    verify_case(ctx, "duplicate-carrier", [x509_ecdsa], now_ms, 2,
                log_pins, None, "InsufficientLogs", carrier="both")
    verify_case(ctx, "invalid-log-id-policy", [x509_ecdsa], now_ms, 1,
                [(b"\x01", "ecdsa", ecdsa_spki)], None, "InvalidPolicy")
    return [version_line.split(" (")[0][:60], "PASS CT v2: 3 accepted, 5 refused"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe", "ReleaseFast"), default="Debug")
    parser.add_argument("--qemu", default=None)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    work = None
    lines: list[str] = []
    try:
        os.umask(0o077)
        SCRATCH.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="ct-v2-", dir=SCRATCH))
        work.chmod(0o700)
        lines = execute(args, work)
    except vec.HarnessFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: unexpected {type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        if work is not None:
            shutil.rmtree(work)
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
