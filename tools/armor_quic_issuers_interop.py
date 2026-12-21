#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mint disposable public QUIC issuer vectors and run the native Zig tests.

The generated CA and Ed25519 server certificates, test epoch, copied probe,
and Zig caches live in a private temporary directory under ``.zig-cache``.
Issuer and server private keys stay in a separate private directory and are
removed before compilation. The Ed25519 leaf uses the public test seed
from armor_quic_pq_interop. No network services are contacted.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time

import armor_quic_pq_interop as pq
import armor_quic_status_interop as status

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / ".zig-cache"
SCHEMES = (
    ("0401", "rsa", "sha256", "sha256WithRSAEncryption"),
    ("0501", "rsa", "sha384", "sha384WithRSAEncryption"),
    ("0601", "rsa", "sha512", "sha512WithRSAEncryption"),
    ("0403", "p256", "sha256", "ecdsa-with-SHA256"),
    ("0503", "p384", "sha384", "ecdsa-with-SHA384"),
    ("0807", "ed25519", None, "ED25519"),
    ("0804", "rsa", "sha256", "rsassaPss"),
    ("0805", "rsa", "sha384", "rsassaPss"),
    ("0806", "rsa", "sha512", "rsassaPss"),
    ("0904", "mldsa44", None, "ML-DSA-44"),
    ("0905", "mldsa65", None, "ML-DSA-65"),
    ("0906", "mldsa87", None, "ML-DSA-87"),
)
EXPECTED_TESTS = tuple(f"QUIC issuer {identifier}" for identifier, *_ in SCHEMES)
TEST_FILTER = "QUIC issuer"

HarnessFailure = status.HarnessFailure
require = status.require
openssl_text = status.openssl_text
resolve_executable = status.resolve_executable


def ca_parameters(algorithm: str) -> tuple[str, tuple[str, ...], str | None, str]:
    if algorithm == "rsa":
        return "RSA:2048", (), "sha256", "rsaEncryption"
    if algorithm == "p256":
        return "ec", ("-pkeyopt", "ec_paramgen_curve:prime256v1"), "sha256", "id-ecPublicKey"
    if algorithm == "p384":
        return "ec", ("-pkeyopt", "ec_paramgen_curve:secp384r1"), "sha384", "id-ecPublicKey"
    if algorithm == "ed25519":
        return "ED25519", (), None, "ED25519"
    if algorithm.startswith("mldsa"):
        width = algorithm.removeprefix("mldsa")
        return f"ML-DSA-{width}", (), None, f"ML-DSA-{width}"
    raise HarnessFailure("unsupported disposable issuer profile")


def make_ca(
    openssl: str,
    env: dict[str, str],
    private: Path,
    algorithm: str,
) -> tuple[Path, Path]:
    newkey, key_options, digest, _ = ca_parameters(algorithm)
    key = private / f"{algorithm}-ca.key"
    cert = private / f"{algorithm}-ca.pem"
    arguments: list[object] = [
        "req", "-x509", "-new", "-newkey", newkey, *key_options, "-nodes",
        "-subj", f"/CN=Onyx disposable QUIC issuer {algorithm}",
        "-days", "2", "-set_serial", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", key, "-out", cert,
    ]
    if digest is not None:
        arguments.append("-" + digest)
    openssl_text(openssl, env, private, *arguments)
    return cert, key


def issue_leaf(
    openssl: str,
    env: dict[str, str],
    private: Path,
    vectors: Path,
    identifier: str,
    ca: tuple[Path, Path],
    digest: str | None,
    signature_algorithm: str,
) -> Path:
    case = vectors / identifier
    case.mkdir(mode=0o700)
    pem = private / f"{identifier}-leaf.pem"
    der = case / "leaf.der"
    arguments: list[object] = [
        "x509", "-req", "-in", private / "leaf.csr",
        "-CA", ca[0], "-CAkey", ca[1], "-set_serial", "0x" + identifier, "-days", "1",
        "-extfile", private / "leaf.ext",
    ]
    if digest is not None:
        arguments.append("-" + digest)
    if signature_algorithm == "rsassaPss":
        arguments.extend((
            "-sigopt", "rsa_padding_mode:pss",
            "-sigopt", "rsa_pss_saltlen:digest",
            "-sigopt", f"rsa_mgf1_md:{digest}",
        ))
    arguments.extend(("-out", pem))
    openssl_text(openssl, env, private, *arguments)
    openssl_text(openssl, env, private, "x509", "-in", pem, "-outform", "DER", "-out", der)
    return pem


def extension_value(openssl: str, env: dict[str, str], cert: Path, name: str) -> str:
    output = openssl_text(openssl, env, cert.parent, "x509", "-in", cert, "-noout", "-ext", name)
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    require(len(lines) == 2, "OpenSSL returned an unexpected certificate extension format")
    return lines[1]


def verify_ca(
    openssl: str,
    env: dict[str, str],
    cert: Path,
    algorithm: str,
) -> None:
    _, _, _, public_algorithm = ca_parameters(algorithm)
    text = openssl_text(openssl, env, cert.parent, "x509", "-in", cert, "-noout", "-text")
    require(f"Public Key Algorithm: {public_algorithm}" in text,
            f"generated {algorithm} CA has the wrong public key algorithm")
    if algorithm == "p256":
        require("ASN1 OID: prime256v1" in text, "generated P-256 CA uses the wrong curve")
    elif algorithm == "p384":
        require("ASN1 OID: secp384r1" in text, "generated P-384 CA uses the wrong curve")
    require(extension_value(openssl, env, cert, "basicConstraints") == "CA:TRUE",
            f"generated {algorithm} CA is not CA:TRUE")
    require("Certificate Sign" in extension_value(openssl, env, cert, "keyUsage"),
            f"generated {algorithm} CA lacks keyCertSign")


def verify_leaf(
    openssl: str,
    env: dict[str, str],
    ca_pem: Path,
    leaf_pem: Path,
    algorithm: str,
    expected_signature: str,
    digest: str | None,
) -> None:
    text = openssl_text(openssl, env, leaf_pem.parent, "x509", "-in", leaf_pem, "-noout", "-text")
    require(text.count(f"Signature Algorithm: {expected_signature}") == 2,
            "generated leaf has the wrong issuer signature algorithm")
    require(extension_value(openssl, env, leaf_pem, "basicConstraints") == "CA:FALSE",
            "generated Ed25519 leaf is not CA:FALSE")
    require(extension_value(openssl, env, leaf_pem, "keyUsage") == "Digital Signature",
            "generated Ed25519 leaf does not have digitalSignature-only key usage")
    require(extension_value(openssl, env, leaf_pem, "extendedKeyUsage") == "TLS Web Server Authentication",
            "generated Ed25519 leaf does not have the sslserver EKU")
    require(extension_value(openssl, env, leaf_pem, "subjectAltName") == "DNS:quic.test",
            "generated Ed25519 leaf does not have the quic.test SAN")

    if algorithm == "rsa" and expected_signature == "rsassaPss":
        require(digest is not None, "RSA-PSS issuer signature lacks a digest")
        text_lower = text.lower()
        require(f"hash algorithm: {digest}" in text_lower and
                f"mask algorithm: mgf1 with {digest}" in text_lower,
                "generated RSA-PSS leaf has mismatched digest parameters")
        salt_bytes = {"sha256": 32, "sha384": 48, "sha512": 64}[digest]
        require(f"salt length: 0x{salt_bytes:x}" in text_lower,
                "generated RSA-PSS leaf does not use digest-sized salt")

    checked = openssl_text(
        openssl, env, leaf_pem.parent,
        "verify", "-purpose", "sslserver", "-verify_hostname", "quic.test",
        "-CAfile", ca_pem, "-no-CApath", "-no-CAstore", leaf_pem,
    )
    require(checked.strip().endswith(": OK"), "OpenSSL did not verify a generated QUIC server chain")


def generate_vectors(openssl: str, env: dict[str, str], work: Path) -> Path:
    vectors = work / "vectors"
    vectors.mkdir(mode=0o700)
    probe = vectors / "probe.zig"
    shutil.copyfile(ROOT / "tools" / "armor_quic_issuers.zig", probe)

    with tempfile.TemporaryDirectory(prefix="private-", dir=work) as directory:
        private = Path(directory)
        (private / "leaf.ext").write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:quic.test\n",
            encoding="ascii",
        )
        leaf_key = private / "leaf.pk8.der"
        leaf_key.write_bytes(pq.ED25519_PKCS8_PREFIX + pq.ED25519_TEST_SEED)
        openssl_text(
            openssl, env, private,
            "req", "-new", "-key", leaf_key, "-keyform", "DER",
            "-subj", "/CN=quic.test", "-out", private / "leaf.csr",
        )

        ca_profiles = sorted({algorithm for _, algorithm, _, _ in SCHEMES})
        cas: dict[str, tuple[Path, Path]] = {}
        for algorithm in ca_profiles:
            cas[algorithm] = make_ca(openssl, env, private, algorithm)
            verify_ca(openssl, env, cas[algorithm][0], algorithm)

        for identifier, algorithm, digest, signature in SCHEMES:
            ca = cas[algorithm]
            leaf = issue_leaf(openssl, env, private, vectors, identifier, ca, digest, signature)
            verify_leaf(openssl, env, ca[0], leaf, algorithm, signature, digest)
            ca_der = vectors / identifier / "ca.der"
            openssl_text(openssl, env, private, "x509", "-in", ca[0], "-outform", "DER", "-out", ca_der)

    (vectors / "time").write_text(str(int(time.time())), encoding="ascii")
    return probe


def check_tests(output: bytes) -> None:
    """Require the actual named execution records and one terminal summary."""
    count = len(EXPECTED_TESTS)
    lines = [f"{i}/{count} probe.test.{name}...OK".encode("ascii")
             for i, name in enumerate(EXPECTED_TESTS, 1)]
    lines.append(f"All {count} tests passed.".encode("ascii"))
    require(output.splitlines() == lines, "expected all twelve distinct QUIC issuer test results")


def run_zig(args: argparse.Namespace, work: Path, probe: Path, destination: Path | None) -> str:
    binary = work / ("probe.exe" if destination else "probe")
    cache = work / "zig-cache"
    target = "aarch64-linux-musl" if args.qemu else args.target
    flags = ["-Osafe" if args.optimize == "ReleaseSafe" else "-Odebug"]
    command = [
        args.zig, "test", "--cache-dir", str(cache), "--global-cache-dir", str(cache / "global"),
        "--test-filter", TEST_FILTER,
    ]
    if target:
        flags.extend(("-target", target))
        command.extend(("--test-no-exec", f"-femit-bin={binary}"))
    if destination:
        command.extend(("--stack", "67108864"))
    command.extend((
        *flags, "--dep", "onyx_server", f"-Mroot={probe}",
        *flags, "-Monyx_server=src/root.zig",
    ))
    output = status.run(command, cwd=ROOT, env=dict(os.environ), timeout=300)
    if destination:
        # Only publish the test executable after a successful build. Keep
        # compiler intermediates, including the PDB, inside the scratch tree.
        with binary.open("rb") as src, destination.open("xb") as dst:
            try:
                shutil.copyfileobj(src, dst)
                dst.flush()
            except BaseException:
                destination.unlink()
                raise
        return "Windows binary compiled, execution required"
    if args.qemu:
        output = status.run((args.qemu, str(binary)), cwd=ROOT, env=dict(os.environ), timeout=300)
    check_tests(output)
    return f"12/12 issuer tests passed on {target or 'native'}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.x or 4.x executable")
    parser.add_argument("--zig", default="zig", help="Zig compiler executable")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe"), default="Debug")
    parser.add_argument("--qemu", help="optional qemu-aarch64 executable for an aarch64-linux-musl test")
    parser.add_argument("--target", choices=("x86_64-windows",))
    parser.add_argument("--emit-bin", help="new Windows test binary destination under the repository")
    args = parser.parse_args()
    require((args.target == "x86_64-windows") == (args.emit_bin is not None),
            "--target x86_64-windows and --emit-bin must be supplied together")
    require(not (args.target and args.qemu), "select either Windows compilation or QEMU execution")
    destination = status.validate_emit_bin(args.emit_bin)
    args.openssl = resolve_executable(args.openssl, "OpenSSL")
    args.zig = resolve_executable(args.zig, "Zig")
    if args.qemu:
        args.qemu = resolve_executable(args.qemu, "qemu-aarch64")
    os.environ["OPENSSL_CONF"] = os.devnull
    env = dict(os.environ)
    old_umask = os.umask(0o077)
    try:
        version = openssl_text(args.openssl, env, ROOT, "version").strip()
        require(status.OPENSSL_VERSION.match(version) is not None,
                "QUIC issuer interop requires OpenSSL 3.5.x or 4.x")
        SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-quic-issuers-", dir=SCRATCH) as name:
            work = Path(name)
            probe = generate_vectors(args.openssl, env, work)
            result = run_zig(args, work, probe, destination)
        print(f"PASS {version.split()[1]} verified 12 QUIC issuer paths, {args.optimize}, {result}")
    finally:
        os.umask(old_umask)


def handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("FAIL Armor QUIC issuer interop: interrupted; temporary material was removed")
    except OSError as exc:
        sys.exit(f"FAIL Armor QUIC issuer interop: {type(exc).__name__}")
    except HarnessFailure as exc:
        sys.exit(f"FAIL Armor QUIC issuer interop: {exc}")
