#!/usr/bin/env python3
"""Exercise ML-DSA CertificateVerify signing against disposable local PKI.

    python3 -B tools/armor_mldsa_sign_interop.py \
        --signer /path/to/armor_mldsa_signer [--openssl /path/to/openssl]

The signer is given a canonical 54-byte seed-only PKCS#8 value on stdin. All
keys, certificates, signatures and Java classes are created under .zig-cache
with a private umask and removed automatically. No private-key bytes are sent
in command arguments or written to the harness output.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tools" / "fixtures" / "armor_mldsa_cv"
JAVA_SOURCE = Path(__file__).with_name("ArmorMldsaVerify.java")
SCHEMES = {
    "mldsa44": ("ML-DSA-44", 0x11, 2420),
    "mldsa65": ("ML-DSA-65", 0x12, 3309),
    "mldsa87": ("ML-DSA-87", 0x13, 4627),
}
ROLES = {
    "client": "client.armor.test",
    "server": "server.armor.test",
}
HASHES = ("sha256", "sha384")
EKU_OIDS = {
    "client": "1.3.6.1.5.5.7.3.2",
    "server": "1.3.6.1.5.5.7.3.1",
    "ocsp": "1.3.6.1.5.5.7.3.9",
    "any": "2.5.29.37.0",
}


class HarnessFailure(RuntimeError):
    """A sanitized harness failure without subprocess output or key material."""


def require(condition: bool, label: str) -> None:
    if not condition:
        raise HarnessFailure(label)


def invoke(*args: object, input_bytes: bytes | None = None, timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            tuple(str(arg) for arg in args),
            input=input_bytes,
            stdin=subprocess.DEVNULL if input_bytes is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HarnessFailure("a local tool could not complete") from exc


def command(*args: object, input_bytes: bytes | None = None, timeout: int = 60) -> bytes:
    result = invoke(*args, input_bytes=input_bytes, timeout=timeout)
    require(result.returncode == 0, "a local crypto or Java command failed")
    return result.stdout


def seed_only_prefix(scheme: str) -> bytes:
    return bytes.fromhex("3034020100300b06096086480165030403") + bytes((SCHEMES[scheme][1],)) + bytes.fromhex("04228020")


def create_ca(
    openssl: str,
    work: Path,
    name: str,
    subject: str,
    *,
    with_ski: bool = False,
) -> dict[str, Path]:
    directory = work / name
    directory.mkdir(mode=0o700)
    (directory / "newcerts").mkdir(mode=0o700)
    (directory / "index.txt").write_bytes(b"")
    (directory / "serial").write_text("01\n", encoding="ascii")
    key = directory / "ca.key.pem"
    cert = directory / "ca.pem"
    der = directory / "ca.der"
    req_args: list[object] = [
        openssl, "req", "-x509", "-newkey", "ED25519", "-nodes",
        "-keyout", key, "-out", cert, "-days", "3650", "-subj", subject,
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ]
    if with_ski:
        req_args.extend(("-addext", "subjectKeyIdentifier=hash"))
    command(*req_args)
    text = command(openssl, "x509", "-in", cert, "-noout", "-text").decode("ascii", "replace")
    require("X509v3 Basic Constraints: critical" in text and "CA:TRUE" in text,
            "generated CA is not marked CA:TRUE")
    require("X509v3 Key Usage: critical" in text and "Certificate Sign" in text,
            "generated CA lacks keyCertSign")
    require("X509v3 Extended Key Usage" not in text,
            "generated CA unexpectedly has an extended key usage")
    command(openssl, "x509", "-in", cert, "-outform", "DER", "-out", der)

    config = directory / "ca.cnf"
    config.write_text(
        "[ ca ]\n"
        "default_ca = local_ca\n"
        "[ local_ca ]\n"
        f"dir = {directory}\n"
        "database = $dir/index.txt\n"
        "new_certs_dir = $dir/newcerts\n"
        "certificate = $dir/ca.pem\n"
        "private_key = $dir/ca.key.pem\n"
        "serial = $dir/serial\n"
        "default_md = sha256\n"
        "default_days = 3\n"
        "policy = local_policy\n"
        "unique_subject = no\n"
        "copy_extensions = none\n"
        "[ local_policy ]\n"
        "commonName = supplied\n",
        encoding="ascii",
    )
    return {"key": key, "cert": cert, "der": der, "config": config, "dir": directory}


def generate_seed_only_key(openssl: str, work: Path, scheme: str, label: str) -> dict[str, object]:
    private_key = work / f"{label}.pk8.der"
    command(
        openssl, "genpkey", "-algorithm", SCHEMES[scheme][0],
        "-provparam", "ml-dsa.output_formats=seed-only",
        "-outform", "DER", "-out", private_key,
    )
    encoded = private_key.read_bytes()
    require(len(encoded) == 54 and encoded[:22] == seed_only_prefix(scheme),
            "OpenSSL did not emit canonical seed-only PKCS#8")
    command(openssl, "pkey", "-inform", "DER", "-in", private_key, "-check", "-noout")
    return {"path": private_key, "encoded": encoded, "seed": encoded[22:]}


def write_leaf_profile(
    work: Path,
    name: str,
    eku_oid: str | None,
    san: str,
    key_usage: str,
    *,
    require_aki: bool = False,
) -> Path:
    ext = work / f"{name}.ext"
    lines = [
        "[ leaf ]",
        "basicConstraints = critical,CA:FALSE",
        f"keyUsage = {key_usage}",
    ]
    if eku_oid is not None:
        lines.append(f"extendedKeyUsage = {eku_oid}")
    lines.append(f"subjectAltName = DNS:{san}")
    if require_aki:
        lines.append("authorityKeyIdentifier = keyid:always")
    ext.write_text("\n".join(lines) + "\n", encoding="ascii")
    return ext


def issue_leaf(
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    private_key: dict[str, object],
    name: str,
    role: str,
    *,
    eku_oid: str | None = None,
    san: str | None = None,
    include_eku: bool = True,
    key_usage: str = "critical,digitalSignature",
    expired: bool = False,
    require_aki: bool = False,
) -> dict[str, Path]:
    host = ROLES[role]
    cert_pem = work / f"{name}.cert.pem"
    cert_der = work / f"{name}.cert.der"
    csr = work / f"{name}.csr.pem"
    ext = write_leaf_profile(
        work,
        name,
        (eku_oid if eku_oid is not None else EKU_OIDS[role]) if include_eku else None,
        san or host,
        key_usage,
        require_aki=require_aki,
    )
    command(
        openssl, "req", "-new", "-keyform", "DER", "-key", private_key["path"],
        "-out", csr, "-subj", f"/CN={host}",
    )
    ca_args: tuple[object, ...] = ()
    if expired:
        ca_args = ("-startdate", "20200101000000Z", "-enddate", "20200102000000Z")
    command(
        openssl, "ca", "-batch", "-config", ca["config"], "-in", csr, "-out", cert_pem,
        "-extfile", ext, "-extensions", "leaf", "-notext", *ca_args,
    )
    command(openssl, "x509", "-in", cert_pem, "-outform", "DER", "-out", cert_der)
    return {"pem": cert_pem, "der": cert_der, "csr": csr, "ext": ext}


def extension_value(openssl: str, cert: Path, extension: str) -> str:
    output = command(openssl, "x509", "-in", cert, "-noout", "-ext", extension).decode("ascii", "replace")
    lines = output.splitlines()
    return " ".join(line.strip() for line in lines[1:] if line.strip())


def verify_positive_profile(openssl: str, ca: dict[str, Path], leaf: dict[str, Path], role: str) -> None:
    require(extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
            "generated leaf is not CA:FALSE")
    require(extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
            "generated leaf does not have digitalSignature-only key usage")
    expected_eku = "TLS Web Client Authentication" if role == "client" else "TLS Web Server Authentication"
    require(extension_value(openssl, leaf["pem"], "extendedKeyUsage") == expected_eku,
            "generated leaf EKU is not exact for its role")
    require(extension_value(openssl, leaf["pem"], "subjectAltName") == f"DNS:{ROLES[role]}",
            "generated leaf SAN is not exact for its role")
    purpose = "sslclient" if role == "client" else "sslserver"
    command(openssl, "verify", "-CAfile", ca["cert"], "-purpose", purpose, leaf["pem"])


def certificate_verify_input(role: str, hash_name: str, transcript: bytes) -> bytes:
    context = f"TLS 1.3, {role} CertificateVerify".encode("ascii")
    digest = hashlib.new(hash_name, transcript).digest()
    return b"\x20" * 64 + context + b"\x00" + digest


def signer_result(
    signer: Path,
    role: str,
    scheme: str,
    hash_name: str,
    ca_der: Path,
    leaf_der: Path,
    encoded_key: bytes,
) -> subprocess.CompletedProcess[bytes]:
    return invoke(signer, role, scheme, hash_name, ca_der, leaf_der, input_bytes=encoded_key)


def check_rejection_result(
    result: subprocess.CompletedProcess[bytes],
    expected_error: str,
    encoded_key: bytes,
    label: str,
) -> None:
    require(result.returncode == 1 and result.stdout == b"", f"signer produced a proof for rejected {label}")
    match = re.fullmatch(rb"armor_mldsa_sign: ([A-Za-z][A-Za-z0-9]*)\n", result.stderr)
    require(match is not None, f"signer did not return one sanitized typed error for {label}")
    actual_error = match.group(1).decode("ascii")
    require(actual_error == expected_error, f"unexpected signer error for {label}: {actual_error}")
    if len(encoded_key) >= 54:
        seed_hex = encoded_key[-32:].hex().encode("ascii")
        require(seed_hex not in result.stderr.lower(), f"signer exposed private material for {label}")


def expect_rejection(
    signer: Path,
    role: str,
    scheme: str,
    ca_der: Path,
    leaf_der: Path,
    encoded_key: bytes,
    label: str,
    expected_error: str,
) -> None:
    result = signer_result(signer, role, scheme, "sha256", ca_der, leaf_der, encoded_key)
    check_rejection_result(result, expected_error, encoded_key, label)


def check_verifier_result(
    result: subprocess.CompletedProcess[bytes],
    expected: bytes,
    verifier: str,
) -> None:
    require(result.returncode == 0, f"{verifier} rejected a valid proof")
    require(result.stdout == expected, f"{verifier} did not emit its success marker")


def negative_control_checks() -> None:
    def require_guard_rejects(action: Callable[[], None], label: str) -> None:
        try:
            action()
        except HarnessFailure:
            return
        raise HarnessFailure(f"negative control passed unexpectedly: {label}")

    unrelated_error = subprocess.CompletedProcess(
        (), 1, b"", b"armor_mldsa_sign: FileNotFound\n",
    )
    require_guard_rejects(
        lambda: check_rejection_result(unrelated_error, "BadSignature", b"", "mock sibling CA"),
        "unrelated signer error",
    )
    require_guard_rejects(
        lambda: check_verifier_result(
            subprocess.CompletedProcess((), 0, b"", b""),
            b"Signature Verified Successfully\n",
            "OpenSSL",
        ),
        "zero-exit verifier with empty stdout",
    )


def verify_public_proof(
    openssl: str,
    java: str,
    classes: Path,
    scheme: str,
    leaf: dict[str, Path],
    message_path: Path,
    signature: bytes,
    signature_path: Path,
) -> None:
    signature_path.write_bytes(signature)
    public_pem = signature_path.with_suffix(".pub.pem")
    command(openssl, "x509", "-in", leaf["pem"], "-pubkey", "-noout", "-out", public_pem)
    openssl_result = invoke(
        openssl, "pkeyutl", "-verify", "-rawin", "-pkeyopt", "context-string:",
        "-pubin", "-inkey", public_pem, "-in", message_path, "-sigfile", signature_path,
    )
    check_verifier_result(openssl_result, b"Signature Verified Successfully\n", "OpenSSL")
    java_result = invoke(
        java, "-cp", classes, "ArmorMldsaVerify", scheme, leaf["der"], message_path, signature_path,
    )
    check_verifier_result(java_result, b"VERIFIED\n", "JDK SUN")


def sign_and_verify(
    signer: Path,
    openssl: str,
    java: str,
    classes: Path,
    scheme: str,
    role: str,
    hash_name: str,
    ca: dict[str, Path],
    leaf: dict[str, Path],
    key: dict[str, object],
    work: Path,
    label: str,
) -> None:
    transcript = (FIXTURES / "transcript.bin").read_bytes()
    message_path = work / f"{label}.{hash_name}.cv-input.bin"
    message_path.write_bytes(certificate_verify_input(role, hash_name, transcript))
    result = signer_result(signer, role, scheme, hash_name, ca["der"], leaf["der"], key["encoded"])
    require(result.returncode == 0, f"signer rejected valid {label} credentials")
    require(len(result.stdout) == SCHEMES[scheme][2], f"signer returned non-raw or wrong-size {label} proof")
    verify_public_proof(
        openssl, java, classes, scheme, leaf, message_path, result.stdout,
        work / f"{label}.{hash_name}.sig",
    )


def version_checks(openssl: str, java: str, javac: str) -> tuple[str, str]:
    openssl_version = command(openssl, "version").decode("ascii", "replace").strip()
    match = re.search(r"OpenSSL\s+(\d+)\.(\d+)", openssl_version)
    require(match is not None and (int(match.group(1)), int(match.group(2))) >= (3, 5),
            "OpenSSL 3.5 or newer is required")
    algorithms = command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    require(all(SCHEMES[name][0] in algorithms for name in SCHEMES),
            "OpenSSL lacks one or more ML-DSA variants")
    java_result = invoke(java, "-version")
    javac_result = invoke(javac, "-version")
    require(java_result.returncode == 0 and javac_result.returncode == 0,
            "JDK 25 tools could not start")
    java_version = (java_result.stdout + java_result.stderr + javac_result.stdout + javac_result.stderr).decode(
        "ascii", "replace"
    )
    require(re.search(r'openjdk version "25(?:\.|" )', java_version, re.IGNORECASE) is not None and
            re.search(r"javac 25(?:\.|\s)", java_version) is not None,
            "JDK 25 and javac 25 are required")
    return openssl_version.splitlines()[0], next(
        (line.strip() for line in java_version.splitlines() if "version \"25" in line),
        "JDK 25",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signer", required=True, type=Path, help="ML-DSA signer executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ executable")
    args = parser.parse_args()
    signer = args.signer.resolve()
    require(signer.is_file() and os.access(signer, os.X_OK), "signer executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    negative_control_checks()

    java = "java"
    javac = "javac"
    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-sign-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            openssl_version, java_version = version_checks(openssl, java, javac)
            classes = work / "classes"
            classes.mkdir(mode=0o700)
            command(javac, "-d", classes, JAVA_SOURCE)

            ca = create_ca(openssl, work, "root", "/CN=Onyx Server Armor ML-DSA Test CA")
            keys: dict[tuple[str, str], dict[str, object]] = {}
            leaves: dict[tuple[str, str], dict[str, Path]] = {}
            seeds: set[bytes] = set()
            for scheme in SCHEMES:
                for role in ROLES:
                    key = generate_seed_only_key(openssl, work, scheme, f"{scheme}-{role}")
                    require(key["seed"] not in seeds, "OpenSSL generated a duplicate ML-DSA seed")
                    seeds.add(key["seed"])
                    keys[(scheme, role)] = key
                    leaf = issue_leaf(openssl, work, ca, key, f"{scheme}-{role}", role)
                    verify_positive_profile(openssl, ca, leaf, role)
                    leaves[(scheme, role)] = leaf

            require(len(seeds) == 6, "the role and parameter-set leaf keys are not all distinct")
            transcript = (FIXTURES / "transcript.bin").read_bytes()
            for role in ROLES:
                for hash_name in HASHES:
                    (work / f"fixture.{role}.{hash_name}.cv-input.bin").write_bytes(
                        certificate_verify_input(role, hash_name, transcript)
                    )

            matrix_count = 0
            for scheme in SCHEMES:
                for role in ROLES:
                    for hash_name in HASHES:
                        sign_and_verify(
                            signer, openssl, java, classes, scheme, role, hash_name, ca,
                            leaves[(scheme, role)], keys[(scheme, role)], work,
                            f"matrix-{scheme}-{role}",
                        )
                        matrix_count += 1

            rejects = {"same_dn_sibling_ca": 0, "bad_eku": 0, "bad_san": 0,
                       "expired": 0, "bad_key_usage": 0, "key_mismatch": 0,
                       "malformed_or_no_proof": 0}
            sibling_ca = create_ca(openssl, work, "sibling", "/CN=Onyx Server Armor ML-DSA Test CA")
            sibling_leaf = issue_leaf(
                openssl, work, sibling_ca, keys[("mldsa65", "server")],
                "same-dn-sibling-issued", "server",
            )
            expect_rejection(
                signer, "server", "mldsa65", ca["der"], sibling_leaf["der"],
                keys[("mldsa65", "server")]["encoded"], "same-DN sibling CA", "BadSignature",
            )
            rejects["same_dn_sibling_ca"] += 1

            for role in ROLES:
                key = keys[("mldsa65", role)]
                for eku_name in ("ocsp", "any", "server" if role == "client" else "client"):
                    bad_leaf = issue_leaf(
                        openssl, work, ca, key, f"bad-eku-{role}-{eku_name}", role,
                        eku_oid=EKU_OIDS[eku_name],
                    )
                    expect_rejection(
                        signer, role, "mldsa65", ca["der"], bad_leaf["der"], key["encoded"],
                        f"{role} EKU {eku_name}", "InvalidExtendedKeyUsage",
                    )
                    rejects["bad_eku"] += 1

                missing_eku_leaf = issue_leaf(
                    openssl, work, ca, key, f"missing-eku-{role}", role, include_eku=False,
                )
                expect_rejection(
                    signer, role, "mldsa65", ca["der"], missing_eku_leaf["der"], key["encoded"],
                    f"{role} missing EKU", "InvalidExtendedKeyUsage",
                )
                rejects["bad_eku"] += 1

                forbidden_usage_leaf = issue_leaf(
                    openssl, work, ca, key, f"bad-key-usage-{role}", role,
                    key_usage="critical,digitalSignature,keyCertSign",
                )
                expect_rejection(
                    signer, role, "mldsa65", ca["der"], forbidden_usage_leaf["der"], key["encoded"],
                    f"{role} leaf keyCertSign", "InvalidLeafCertificate",
                )
                rejects["bad_key_usage"] += 1

                wrong_san = ROLES["client" if role == "server" else "server"]
                bad_leaf = issue_leaf(
                    openssl, work, ca, key, f"bad-san-{role}", role, san=wrong_san,
                )
                expect_rejection(
                    signer, role, "mldsa65", ca["der"], bad_leaf["der"], key["encoded"],
                    f"{role} SAN mismatch", "InvalidLeafCertificate",
                )
                rejects["bad_san"] += 1

                expired_leaf = issue_leaf(
                    openssl, work, ca, key, f"expired-{role}", role, expired=True,
                )
                expect_rejection(
                    signer, role, "mldsa65", ca["der"], expired_leaf["der"], key["encoded"],
                    f"expired {role} leaf", "Expired",
                )
                rejects["expired"] += 1

            original_key = keys[("mldsa65", "server")]
            replacement_key = generate_seed_only_key(openssl, work, "mldsa65", "replacement-server")
            require(replacement_key["seed"] not in seeds, "replacement key reused an existing seed")
            replacement_leaf = issue_leaf(
                openssl, work, ca, replacement_key, "replacement-server", "server",
            )
            verify_positive_profile(openssl, ca, replacement_leaf, "server")
            sign_and_verify(
                signer, openssl, java, classes, "mldsa65", "server", "sha256", ca,
                replacement_leaf, replacement_key, work, "credential-replacement",
            )
            expect_rejection(
                signer, "server", "mldsa65", ca["der"], replacement_leaf["der"],
                original_key["encoded"], "replacement leaf with original key", "PublicKeyMismatch",
            )
            expect_rejection(
                signer, "server", "mldsa65", ca["der"], leaves[("mldsa65", "server")]["der"],
                replacement_key["encoded"], "original leaf with replacement key", "PublicKeyMismatch",
            )
            rejects["key_mismatch"] += 2

            sign_and_verify(
                signer, openssl, java, classes, "mldsa65", "server", "sha256", ca,
                leaves[("mldsa65", "server")], original_key, work, "credential-rollback",
            )

            valid_leaf = leaves[("mldsa65", "server")]
            valid_key = keys[("mldsa65", "server")]["encoded"]
            for label, malformed in (
                ("empty seed/no proof", b""),
                ("truncated seed-only key", valid_key[:53]),
                ("seed-only key with trailing byte", valid_key + b"\x00"),
                ("invalid outer DER tag", b"\x31" + valid_key[1:]),
                ("invalid seed octet length", valid_key[:21] + b"\x21" + valid_key[22:]),
                ("wrong ML-DSA algorithm OID", valid_key[:17] + b"\x11" + valid_key[18:]),
            ):
                expect_rejection(
                    signer, "server", "mldsa65", ca["der"], valid_leaf["der"], malformed, label,
                    "InvalidPrivateKeyInfo",
                )
                rejects["malformed_or_no_proof"] += 1

            malformed_root = work / "malformed-root.der"
            malformed_root.write_bytes(b"\x30\x00")
            expect_rejection(
                signer, "server", "mldsa65", malformed_root, valid_leaf["der"], valid_key,
                "malformed root certificate", "Truncated",
            )
            rejects["malformed_or_no_proof"] += 1
            malformed_leaf = work / "malformed-leaf.der"
            malformed_leaf.write_bytes(b"\x30\x00")
            expect_rejection(
                signer, "server", "mldsa65", ca["der"], malformed_leaf, valid_key,
                "malformed leaf certificate", "Truncated",
            )
            rejects["malformed_or_no_proof"] += 1

            print(openssl_version)
            print(java_version)
            print(f"PASS public proof matrix: {matrix_count} proofs; OpenSSL={matrix_count}; JDK25-SUN={matrix_count}")
            print(
                "PASS rejected inputs: "
                f"same-DN sibling CA={rejects['same_dn_sibling_ca']}; "
                f"EKU={rejects['bad_eku']}; SAN={rejects['bad_san']}; "
                f"expired={rejects['expired']}; leaf key usage={rejects['bad_key_usage']}; "
                f"key mismatches={rejects['key_mismatch']}; "
                f"malformed/no-proof={rejects['malformed_or_no_proof']}"
            )
            print("PASS credential replacement and rollback under the same CA; both key/leaf cross-pairs rejected")
            print("PASS replacement and rollback proofs independently verified by OpenSSL and JDK25-SUN")
            print("PASS in-memory negative controls reject unrelated signer errors and empty verifier output")
            print("PASS private PKI files and signer inputs remained in a private temporary directory")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (HarnessFailure, OSError, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA private PKI interop: {exc}")
