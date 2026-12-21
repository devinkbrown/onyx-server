#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a public PQ-issued QUIC trust fixture and run its native Zig test.

All temporary PKI material, fixture source, and Zig output stay in a private
temporary directory under ``.zig-cache``. Use ``--fixture-only`` to validate
certificate creation without running the native test while its target is being
developed.
"""

from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

import armor_mldsa_sign_interop as mldsa
import armor_pq_authority as authority
import armor_pq_compression_interop as compression

ROOT = Path(__file__).resolve().parents[1]
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
ED25519_TEST_SEED = bytes((0x38,)) * 32
OPENSSL_VERSIONS = re.compile(r"^OpenSSL (?:3\.5\.9|4\.1\.1)(?:\s|$)")


def require(condition: bool, message: str) -> None:
    mldsa.require(condition, message)


def openssl_text(openssl: str, *args: object) -> str:
    return mldsa.command(openssl, *args).decode("ascii", "replace")


def extension_value(openssl: str, cert: Path, name: str) -> str:
    output = openssl_text(openssl, "x509", "-in", cert, "-noout", "-ext", name)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    require(len(lines) == 2, "OpenSSL returned an unexpected certificate extension format")
    return lines[1]


def issue_ed25519_leaf(openssl: str, work: Path, issuer: tuple[Path, Path]) -> dict[str, Path]:
    key = work / "quic-test-leaf.pk8.der"
    csr = work / "quic-test-leaf.csr.pem"
    extensions = work / "quic-test-leaf.ext"
    pem = work / "quic-test-leaf.pem"
    der = work / "leaf.der"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:quic.test\n",
        encoding="ascii",
    )
    key.write_bytes(ED25519_PKCS8_PREFIX + ED25519_TEST_SEED)
    mldsa.command(
        openssl,
        "req",
        "-new",
        "-key",
        key,
        "-keyform",
        "DER",
        "-out",
        csr,
        "-subj",
        "/CN=quic.test",
    )
    mldsa.command(
        openssl,
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        issuer[0],
        "-CAkey",
        issuer[1],
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions,
        "-out",
        pem,
    )
    mldsa.command(openssl, "x509", "-in", pem, "-outform", "DER", "-out", der)
    return {"key": key, "csr": csr, "pem": pem, "der": der}


def verify_fixture(
    openssl: str,
    root: dict[str, Path],
    intermediate: tuple[Path, Path],
    leaf: dict[str, Path],
) -> None:
    require(extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
            "Ed25519 leaf is not CA:FALSE")
    require(extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
            "Ed25519 leaf does not have digitalSignature-only key usage")
    require(extension_value(openssl, leaf["pem"], "extendedKeyUsage") == "TLS Web Server Authentication",
            "Ed25519 leaf does not have the sslserver EKU")
    require(extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:quic.test",
            "Ed25519 leaf does not have the quic.test SAN")

    root_text = openssl_text(openssl, "x509", "-in", root["cert"], "-noout", "-text")
    intermediate_text = openssl_text(openssl, "x509", "-in", intermediate[0], "-noout", "-text")
    leaf_text = openssl_text(openssl, "x509", "-in", leaf["pem"], "-noout", "-text")
    require("Public Key Algorithm: ML-DSA-65" in root_text,
            "root does not have an ML-DSA-65 public key")
    require("Public Key Algorithm: ML-DSA-44" in intermediate_text,
            "intermediate does not have an ML-DSA-44 public key")
    require("Signature Algorithm: ML-DSA-65" in intermediate_text,
            "intermediate was not signed by the ML-DSA-65 root")
    require("Public Key Algorithm: ED25519" in leaf_text,
            "leaf does not have the expected Ed25519 public key")
    require(leaf_text.count("Signature Algorithm: ML-DSA-44") == 2,
            "leaf was not issued and signed by the ML-DSA-44 intermediate")

    key_public = mldsa.command(openssl, "pkey", "-inform", "DER", "-in", leaf["key"], "-pubout")
    cert_public = mldsa.command(openssl, "x509", "-in", leaf["pem"], "-pubkey", "-noout")
    require(key_public == cert_public, "Ed25519 leaf certificate does not match the deterministic test key")

    verified = mldsa.command(
        openssl,
        "verify",
        "-CAfile",
        root["cert"],
        "-untrusted",
        intermediate[0],
        "-verify_hostname",
        "quic.test",
        "-purpose",
        "sslserver",
        leaf["pem"],
    ).decode("ascii", "replace")
    require(verified.strip().endswith(": OK"),
            "OpenSSL did not verify the ML-DSA root/intermediate and Ed25519 server leaf")


def write_fixture(
    openssl: str,
    work: Path,
    root: dict[str, Path],
    intermediate: tuple[Path, Path],
    leaf: dict[str, Path],
) -> Path:
    root_der = root["der"]
    intermediate_der = work / "intermediate.der"
    mldsa.command(
        openssl,
        "x509",
        "-in",
        intermediate[0],
        "-outform",
        "DER",
        "-out",
        intermediate_der,
    )
    now = int(time.time())
    fixture = work / "fixture.zig"
    fixture.write_text(
        "pub const leaf: []const u8 = @embedFile(\"leaf.der\");\n"
        "pub const intermediate: []const u8 = @embedFile(\"intermediate.der\");\n"
        "pub const root: []const u8 = @embedFile(\"root.der\");\n"
        f"pub const now: i64 = {now};\n",
        encoding="ascii",
    )
    # The trust fixture embeds only public certificate DER and the current
    # validation epoch. All private keys remain outside the generated source.
    mldsa.require(root_der.is_file() and leaf["der"].is_file(), "public DER fixture files are missing")
    (work / "root.der").write_bytes(root_der.read_bytes())
    return fixture


def emit_zig_output(result: subprocess.CompletedProcess[bytes], private_materials: tuple[bytes, ...]) -> None:
    output = result.stdout + b"\n" + result.stderr
    normalized_output = b"".join(output.split())
    require(b"PRIVATE KEY" not in output, "Zig output contained private-key material")
    for secret in private_materials:
        encoded_forms = [secret, secret.hex().encode("ascii"), base64.b64encode(secret).rstrip(b"=")]
        lines = secret.strip().splitlines()
        if len(lines) > 2 and lines[0].startswith(b"-----BEGIN ") and lines[-1].startswith(b"-----END "):
            pem_payload = b"".join(lines[1:-1])
            decoded = base64.b64decode(pem_payload)
            encoded_forms.extend((
                pem_payload,
                decoded,
                decoded.hex().encode("ascii"),
                base64.b64encode(decoded).rstrip(b"="),
            ))
        require(not any(
            form and (form in output or b"".join(form.split()) in normalized_output)
            for form in encoded_forms
        ),
                "Zig output contained private-key material")
    if result.stdout:
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()


def run_zig_fixture(
    args: argparse.Namespace,
    fixture: Path,
    work: Path,
    private_materials: tuple[bytes, ...],
) -> None:
    root_module = ROOT / "tools" / "armor_quic_pq.zig"
    require(root_module.is_file(), "native armor_quic_pq Zig test is not available yet")
    local_cache = work / ".zig-cache"
    local_cache.mkdir(mode=0o700)
    global_cache = local_cache / "global"
    global_cache.mkdir(mode=0o700)
    binary = work / "armor-quic-pq-test"
    command: list[str] = [
        args.zig,
        "test",
        "--cache-dir",
        str(local_cache),
        "--global-cache-dir",
        str(global_cache),
    ]
    module_flags = ["-Osafe" if args.optimize == "ReleaseSafe" else "-Odebug"]
    if args.qemu:
        module_flags.extend(("-target", "aarch64-linux-musl"))
        command.extend(("--test-no-exec", f"-femit-bin={binary}"))
    command.extend([
        *module_flags,
        "--dep",
        "onyx_server",
        "--dep",
        "fixture",
        "-Mroot=tools/armor_quic_pq.zig",
        *module_flags,
        "-Monyx_server=src/root.zig",
        *module_flags,
        f"-Mfixture={fixture}",
    ])
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise mldsa.HarnessFailure("Zig could not compile the native QUIC PQ fixture") from exc
    emit_zig_output(result, private_materials)
    require(result.returncode == 0, "Zig compilation of the native QUIC PQ fixture failed")

    if args.qemu:
        qemu = str(Path(args.qemu).resolve())
        try:
            executed = subprocess.run(
                (qemu, str(binary)),
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=300,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise mldsa.HarnessFailure("QEMU could not run the native QUIC PQ fixture") from exc
        emit_zig_output(executed, private_materials)
        require(executed.returncode == 0, "QEMU execution of the native QUIC PQ fixture failed")
        test_output = (executed.stdout + b"\n" + executed.stderr).decode("utf-8", "replace")
    else:
        test_output = (result.stdout + b"\n" + result.stderr).decode("utf-8", "replace")
    count = re.search(r"\bAll\s+(\d+)\s+tests?\s+passed\b", test_output, re.IGNORECASE)
    require(count is not None and int(count.group(1)) == 2,
            "expected both ML-DSA and Ed25519 issuer path tests")
    receipts = re.findall(
        r"verified QUIC certificates=(\d+) DER=[1-9]\d* bytes, "
        r"before validation tx=[1-9]\d* rx=[1-9]\d*, dropped=[1-9]\d* bytes, "
        r"request and response FIN policy=(\w+)$",
        test_output, re.MULTILINE,
    )
    require(test_output.count("verified QUIC certificates=") == 4 and sorted(receipts) == [
        ("2", "custom"), ("2", "mldsa_only"), ("9", "custom"), ("9", "ed25519_only"),
    ], "expected exactly one preset and one custom success for each certificate chain")


def prepare_and_verify(openssl: str, work: Path) -> tuple[dict[str, Path], tuple[Path, Path], dict[str, Path]]:
    root = authority.create_ca(openssl, work, "mldsa65", "quic-pq")
    try:
        intermediate = compression.intermediate(openssl, work, (root["cert"], root["key"]))
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        raise mldsa.HarnessFailure("OpenSSL could not create the ML-DSA-44 intermediate") from exc
    leaf = issue_ed25519_leaf(openssl, work, intermediate)
    verify_fixture(openssl, root, intermediate, leaf)
    return root, intermediate, leaf


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    parser.add_argument("--zig", default="zig", help="Zig compiler executable")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe"), default="Debug")
    parser.add_argument("--qemu", help="optional qemu-aarch64 executable for an aarch64-linux-musl test")
    parser.add_argument(
        "--fixture-only",
        action="store_true",
        help="generate and verify public certificates without compiling or running the Zig test",
    )
    args = parser.parse_args()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    os.environ["OPENSSL_CONF"] = os.devnull
    old_umask = os.umask(0o077)
    try:
        version = openssl_text(openssl, "version").strip()
        require(OPENSSL_VERSIONS.match(version) is not None,
                "QUIC PQ fixture requires OpenSSL 3.5.9 or 4.1.1")
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-quic-pq-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            root, intermediate, leaf = prepare_and_verify(openssl, work)
            fixture = write_fixture(openssl, work, root, intermediate, leaf)
            if not args.fixture_only:
                private_materials = (
                    root["key"].read_bytes(),
                    intermediate[1].read_bytes(),
                    leaf["key"].read_bytes(),
                    ED25519_TEST_SEED,
                )
                run_zig_fixture(args, fixture, work, private_materials)
        if args.fixture_only:
            mode = "certificate fixture"
        else:
            mode = f"{args.optimize} aarch64 QEMU fixture" if args.qemu else f"{args.optimize} native fixture"
        print(f"PASS {version}: {mode}; ML-DSA-65 root, ML-DSA-44 intermediate, deterministic Ed25519 leaf")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except mldsa.HarnessFailure as exc:
        print(f"armor_quic_pq_interop: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
