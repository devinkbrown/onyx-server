#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate a disposable ML-DSA issuer chain and run the shared memory probe.

The temporary Zig module embeds only public certificate DER and the current
verification time. All private PKI material stays in a mode-0700 directory
under ``.zig-cache`` and is removed after the measurement.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import armor_mldsa_sign_interop as mldsa
import armor_pq_authority as authority
import armor_quic_pq_interop as quic

ROOT = Path(__file__).resolve().parents[1]
OPENSSL_VERSIONS = re.compile(r"^OpenSSL (?:3\.5\.9|4\.1\.1)(?:\s|$)")


def require(condition: bool, message: str) -> None:
    mldsa.require(condition, message)


def command(openssl: str, *args: object) -> bytes:
    return mldsa.command(openssl, *args)


def openssl_text(openssl: str, *args: object) -> str:
    return command(openssl, *args).decode("ascii", "replace")


def create_intermediate(
    openssl: str,
    work: Path,
    parent: tuple[Path, Path],
    algorithm: str,
    pathlen: int,
    label: str,
) -> tuple[Path, Path]:
    """Issue an ML-DSA CA by CSR with explicit CA profile and subject key identifier."""
    cert = work / f"{label}.pem"
    key = work / f"{label}.key.pem"
    csr = work / f"{label}.csr.pem"
    extensions = work / f"{label}.ext"
    extensions.write_text(
        f"basicConstraints=critical,CA:TRUE,pathlen:{pathlen}\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="ascii",
    )
    command(openssl, "genpkey", "-algorithm", algorithm, "-out", key)
    command(openssl, "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={label}")
    command(
        openssl,
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        parent[0],
        "-CAkey",
        parent[1],
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions,
        "-out",
        cert,
    )
    return cert, key


def as_der(openssl: str, work: Path, cert: Path, label: str) -> Path:
    der = work / f"{label}.der"
    command(openssl, "x509", "-in", cert, "-outform", "DER", "-out", der)
    raw = der.read_bytes()
    require(raw.startswith(b"\x30") and len(raw) > 256, f"{label} DER was empty or malformed")
    return der


def verify_ca(
    openssl: str,
    cert: Path,
    key: Path,
    algorithm: str,
    issuer_algorithm: str,
    pathlen: int,
) -> None:
    text = openssl_text(openssl, "x509", "-in", cert, "-noout", "-text")
    require(
        quic.extension_value(openssl, cert, "basicConstraints") == f"CA:TRUE, pathlen:{pathlen}",
        f"{cert.name} has the wrong CA path length",
    )
    require(
        quic.extension_value(openssl, cert, "keyUsage") == "Certificate Sign, CRL Sign",
        f"{cert.name} lacks keyCertSign or cRLSign",
    )
    public = re.search(r"(?mi)^\s*Public Key Algorithm: ([^\r\n]+)$", text)
    signatures = re.findall(r"(?mi)^\s*Signature Algorithm: ([^\r\n]+)$", text)
    require(public is not None and public.group(1).strip() == algorithm,
            f"{cert.name} has the wrong public-key algorithm")
    require(len(signatures) == 2 and all(value.strip() == issuer_algorithm for value in signatures),
            f"{cert.name} was not signed by the expected issuer algorithm")
    require("X509v3 Subject Key Identifier:" in text, f"{cert.name} omitted subjectKeyIdentifier")
    key_public = command(openssl, "pkey", "-in", key, "-pubout")
    cert_public = command(openssl, "x509", "-in", cert, "-pubkey", "-noout")
    require(key_public == cert_public, f"{cert.name} does not match its private key")


def prepare_chain(openssl: str, work: Path) -> tuple[dict[str, Path], list[tuple[Path, Path]], dict[str, Path]]:
    root = authority.create_ca(openssl, work, "mldsa65", "armor-memory-root")
    ca65_1 = create_intermediate(
        openssl, work, (root["cert"], root["key"]), "ML-DSA-65", 3, "armor-memory-ca65-1",
    )
    ca65_2 = create_intermediate(
        openssl, work, ca65_1, "ML-DSA-65", 2, "armor-memory-ca65-2",
    )
    ca65_3 = create_intermediate(
        openssl, work, ca65_2, "ML-DSA-65", 1, "armor-memory-ca65-3",
    )
    ca44 = create_intermediate(
        openssl, work, ca65_3, "ML-DSA-44", 0, "armor-memory-ca44",
    )
    leaf = quic.issue_ed25519_leaf(openssl, work, ca44)

    verify_ca(openssl, ca65_1[0], ca65_1[1], "ML-DSA-65", "ML-DSA-65", 3)
    verify_ca(openssl, ca65_2[0], ca65_2[1], "ML-DSA-65", "ML-DSA-65", 2)
    verify_ca(openssl, ca65_3[0], ca65_3[1], "ML-DSA-65", "ML-DSA-65", 1)
    verify_ca(openssl, ca44[0], ca44[1], "ML-DSA-44", "ML-DSA-65", 0)

    leaf_text = openssl_text(openssl, "x509", "-in", leaf["pem"], "-noout", "-text")
    require("Public Key Algorithm: ED25519" in leaf_text, "server leaf is not Ed25519")
    require(leaf_text.count("Signature Algorithm: ML-DSA-44") == 2,
            "server leaf was not signed by the ML-DSA-44 issuer")
    require(quic.extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:quic.test",
            "server leaf has the wrong SAN")
    require(quic.extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
            "server leaf is not CA:FALSE")
    require(quic.extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
            "server leaf does not have digitalSignature key usage")
    require(quic.extension_value(openssl, leaf["pem"], "extendedKeyUsage") == "TLS Web Server Authentication",
            "server leaf does not have serverAuth EKU")

    # OpenSSL verifies the full chain from a concatenated leaf-first untrusted
    # bundle. The configured ML-DSA-65 root is the sole trust anchor.
    intermediates = work / "intermediates.pem"
    intermediates.write_bytes(b"".join(cert.read_bytes() for cert in (ca44[0], ca65_3[0], ca65_2[0], ca65_1[0])))
    verification = command(
        openssl,
        "verify",
        "-CAfile",
        root["cert"],
        "-untrusted",
        intermediates,
        "-verify_hostname",
        "quic.test",
        "-purpose",
        "sslserver",
        leaf["pem"],
    ).decode("ascii", "replace")
    require(verification.strip().endswith(": OK"), "OpenSSL did not verify the complete issuer chain")

    root["der"] = as_der(openssl, work, root["cert"], "root")
    ca65_1_der = as_der(openssl, work, ca65_1[0], "intermediate-65-1")
    ca65_2_der = as_der(openssl, work, ca65_2[0], "intermediate-65-2")
    ca65_3_der = as_der(openssl, work, ca65_3[0], "intermediate-65-3")
    ca44_der = as_der(openssl, work, ca44[0], "intermediate-44")
    return root, [(ca65_1_der, ca65_1[1]), (ca65_2_der, ca65_2[1]), (ca65_3_der, ca65_3[1]), (ca44_der, ca44[1])], leaf


def write_fixture(
    work: Path,
    root: dict[str, Path],
    intermediates: list[tuple[Path, Path]],
    leaf: dict[str, Path],
    measure_record_limits: bool,
) -> Path:
    public_files = {
        "leaf.der": leaf["der"],
        "intermediate_44.der": intermediates[3][0],
        "intermediate_65_3.der": intermediates[2][0],
        "intermediate_65_2.der": intermediates[1][0],
        "intermediate_65_1.der": intermediates[0][0],
        "root.der": root["der"],
    }
    for name, path in public_files.items():
        (work / name).write_bytes(path.read_bytes())
    now = int(time.time())
    fixture = work / "fixture.zig"
    fixture.write_text(
        "pub const leaf: []const u8 = @embedFile(\"leaf.der\");\n"
        "pub const intermediate_44: []const u8 = @embedFile(\"intermediate_44.der\");\n"
        "pub const intermediate_65_3: []const u8 = @embedFile(\"intermediate_65_3.der\");\n"
        "pub const intermediate_65_2: []const u8 = @embedFile(\"intermediate_65_2.der\");\n"
        "pub const intermediate_65_1: []const u8 = @embedFile(\"intermediate_65_1.der\");\n"
        "pub const root: []const u8 = @embedFile(\"root.der\");\n"
        f"pub const measure_record_limits: bool = {str(measure_record_limits).lower()};\n"
        f"pub const now: i64 = {now};\n",
        encoding="ascii",
    )
    return fixture


def run_zig(args: argparse.Namespace, fixture: Path, work: Path) -> str:
    local_cache = work / "zig-cache"
    global_cache = local_cache / "global"
    local_cache.mkdir(mode=0o700)
    global_cache.mkdir(mode=0o700)
    command_args = [
        args.zig,
        "run",
        f"-O{args.optimize}",
        "--cache-dir",
        str(local_cache),
        "--global-cache-dir",
        str(global_cache),
        "--dep",
        "memory",
        "--dep",
        "fixture",
        "-Mroot=tools/armor_handshake_memory_pq.zig",
        "--dep",
        "onyx_server",
        "-Mmemory=tools/armor_handshake_memory.zig",
        "-Monyx_server=src/root.zig",
        f"-Mfixture={fixture}",
    ]
    try:
        result = subprocess.run(
            command_args,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise mldsa.HarnessFailure("Zig could not run the PQ handshake memory fixture") from exc
    output = (result.stdout + b"\n" + result.stderr).decode("utf-8", "replace")
    require(result.returncode == 0, "Zig long ML-DSA memory run failed")
    require("PRIVATE KEY" not in output, "Zig output contained private-key material")
    require("complete chain=long-mldsa65 verified_pairs=78 residual_after_deinit_bytes=0" in output,
            "Zig did not complete exactly 78 ML-DSA chain pairs")
    return output


def report(output: str, record_limits: bool = False) -> None:
    preflight = next((line for line in output.splitlines() if line.startswith("preflight chain=long-mldsa65 ")), None)
    require(preflight is not None, "Zig omitted PQ chain preflight evidence")
    samples = [line for line in output.splitlines() if line.startswith("sample chain=long-mldsa65 ")]
    barriers = [line for line in output.splitlines() if line.startswith("barrier chain=long-mldsa65 ")]
    require(len(samples) == 156 and len(barriers) == 18, "Zig emitted an incomplete PQ sample matrix")
    sizes = re.search(r"presented_der_bytes=(\d+) trust_der_bytes=(\d+)", preflight)
    require(sizes is not None, "PQ preflight omitted certificate DER sizes")
    fields = [dict(re.findall(r"(?:^| )([a-z0-9_]+)=([A-Za-z0-9_.-]+)", line)) for line in samples]
    barrier_fields = [dict(re.findall(r"(?:^| )([a-z0-9_]+)=([A-Za-z0-9_.-]+)", line)) for line in barriers]
    peaks = [int(row["peak_requested_heap_bytes"]) for row in fields if "peak_requested_heap_bytes" in row]
    retained = [int(row["retained_requested_heap_bytes"]) for row in fields if "retained_requested_heap_bytes" in row]
    require(len(peaks) == len(samples) and len(retained) == len(samples), "PQ rows omitted memory metrics")
    print(preflight)
    eight_role_sums: dict[tuple[str, str], list[int]] = defaultdict(list)
    for mode in ("direct", "empty_share_hrr"):
        mode_name = "retry" if mode == "empty_share_hrr" else "direct"
        for role in ("client", "server"):
            selected = [row for row in fields if row.get("mode") == mode and row.get("role") == role]
            require(len(selected) == 39, f"incomplete {mode_name} {role} sample count")
            for round_index in range(3):
                eight = [
                    row for row in selected
                    if row.get("concurrency") == "8" and row.get("round") == str(round_index)
                ]
                require(len(eight) == 8, f"incomplete eight-worker {mode_name} {role} round")
                eight_role_sums[(mode, role)].append(
                    sum(int(row["retained_requested_heap_bytes"]) for row in eight)
                )
            print(
                f"summary chain=long-mldsa65 mode={mode_name} role={role} sample_count={len(selected)} "
                f"peak_requested_heap_bytes_max={max(int(row['peak_requested_heap_bytes']) for row in selected)} "
                f"retained_requested_heap_bytes_max={max(int(row['retained_requested_heap_bytes']) for row in selected)} "
                f"eight_live_role_sum_max={max(eight_role_sums[(mode, role)])}",
            )

    eight_barriers = [row for row in barrier_fields if row.get("concurrency") == "8"]
    require(len(eight_barriers) == 6, "incomplete eight-pair barrier evidence")
    for row in eight_barriers:
        mode_name = "retry" if row["mode"] == "empty_share_hrr" else "direct"
        print(
            f"barrier chain=long-mldsa65 mode={mode_name} concurrency=8 round={row['round']} "
            f"verified_pairs={row['verified_count']} retained_pair_sum={row['retained_requested_heap_bytes']} "
            "residual_after_deinit_bytes=0",
        )
    print(
        f"complete chain=long-mldsa65 verified_pairs=78 role_samples={len(samples)} barrier_batches={len(barriers)} "
        f"presented_der_bytes={sizes.group(1)} trust_der_bytes={sizes.group(2)} "
        f"max_peak_requested_heap_bytes={max(peaks)} max_retained_requested_heap_bytes={max(retained)} "
        "residual_after_deinit_bytes=0",
    )
    record_rows = [line for line in output.splitlines() if line.startswith("record-limit chain=long-mldsa65 ")]
    record_complete = "record-limit-complete chain=long-mldsa65 verified_pairs=18 residual_after_deinit_bytes=0"
    markers = [line for line in output.splitlines() if "record-limit-complete" in line]
    require(markers == ([record_complete] if record_limits else []),
            "unexpected, duplicated or incomplete RFC 8449 completion marker")
    require(record_limits or not record_rows, "unexpected RFC 8449 observations")
    if record_limits:
        require(len(record_rows) == 18, "incomplete RFC 8449 record-limit pair count")
        rows = [dict(re.findall(r"(?:^| )([a-z0-9_]+)=([A-Za-z0-9_.-]+)", line)) for line in record_rows]
        expected_modes = {"direct", "empty_share_hrr"}
        limits = {"64", "1024", "16385"}
        matrix = {(row.get("mode"), row.get("client_receive"), row.get("server_receive")) for row in rows}
        expected = {(mode, client_limit, server_limit) for mode in expected_modes for client_limit in limits for server_limit in limits}
        require(matrix == expected, "RFC 8449 record-limit matrix is incomplete or duplicated")
        for row in rows:
            require(row.get("exact_chain") == "1", "record-limit pair did not verify the exact certificate chain")
            require(int(row.get("payload_bytes", "0")) == 32_777, "record-limit pair used a payload too small to fragment")
            client_limit = int(row["server_receive"]) - 1
            server_limit = int(row["client_receive"]) - 1
            expected_client_records = (32_777 + client_limit - 1) // client_limit
            expected_server_records = (32_777 + server_limit - 1) // server_limit
            require(int(row["client_to_server_records"]) == expected_client_records,
                    "client-to-server protected record count does not match negotiated limit")
            require(int(row["server_to_client_records"]) == expected_server_records,
                    "server-to-client protected record count does not match negotiated limit")
            require(int(row["client_to_server_records"]) > 1 and int(row["server_to_client_records"]) > 1,
                    "record-limit payload was not fragmented in both directions")
            for key in (
                "peak_client_requested_heap_bytes",
                "peak_server_requested_heap_bytes",
                "retained_client_requested_heap_bytes",
                "retained_server_requested_heap_bytes",
            ):
                require(int(row.get(key, "0")) > 0, f"record-limit row omitted {key}")
            require(row.get("residual_client_bytes") == "0" and row.get("residual_server_bytes") == "0",
                    "record-limit pair retained allocations after deinit")
        print(record_complete)
        for row in rows:
            print(
                f"record-limit chain=long-mldsa65 mode={'retry' if row['mode'] == 'empty_share_hrr' else 'direct'} "
                f"client_receive={row['client_receive']} server_receive={row['server_receive']} "
                f"payload_bytes={row['payload_bytes']} client_to_server_records={row['client_to_server_records']} "
                f"server_to_client_records={row['server_to_client_records']} "
                f"peak_client_requested_heap_bytes={row['peak_client_requested_heap_bytes']} "
                f"peak_server_requested_heap_bytes={row['peak_server_requested_heap_bytes']} "
                f"retained_client_requested_heap_bytes={row['retained_client_requested_heap_bytes']} "
                f"retained_server_requested_heap_bytes={row['retained_server_requested_heap_bytes']} "
                "residual_after_deinit_bytes=0",
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    parser.add_argument("--zig", default="zig", help="Zig compiler executable")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe"), default="Debug")
    parser.add_argument(
        "--record-limits",
        action="store_true",
        help="also run the 3x3 asymmetric RFC 8449 matrix with direct and retried handshakes",
    )
    args = parser.parse_args()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    os.environ["OPENSSL_CONF"] = os.devnull
    old_umask = os.umask(0o077)
    try:
        version = openssl_text(openssl, "version").strip()
        require(OPENSSL_VERSIONS.match(version) is not None,
                "PQ memory fixture requires OpenSSL 3.5.9 or 4.1.1")
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-memory-pq-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            root, intermediates, leaf = prepare_chain(openssl, work)
            fixture = write_fixture(work, root, intermediates, leaf, args.record_limits)
            output = run_zig(args, fixture, work)
            report(output, args.record_limits)
        print(f"PASS {version}: {args.optimize} long ML-DSA-65 issuer chain, Ed25519 proof, exact 78-pair memory matrix")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except mldsa.HarnessFailure as exc:
        print(f"armor_handshake_memory_pq: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
