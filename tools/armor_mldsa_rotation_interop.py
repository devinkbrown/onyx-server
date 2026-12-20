#!/usr/bin/env python3
"""Exercise next-major ML-DSA TLS credential rotation with independent verifiers.

    python3 -B tools/armor_mldsa_rotation_interop.py \
        --runner .zig-cache/rmap-v2-dev-rotate [--openssl openssl]

The runner receives three canonical 54-byte seed-only PKCS#8 values on stdin
and the corresponding A/B/C leaf certificates on its command line. All keys,
certificates, signatures and Java classes are disposable and private under
.zig-cache. Private-key bytes are never passed in command arguments or logged.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from armor_mldsa_sign_interop import (
    FIXTURES,
    JAVA_SOURCE,
    ROLES,
    SCHEMES,
    HarnessFailure,
    certificate_verify_input,
    command,
    create_ca,
    generate_seed_only_key,
    invoke,
    issue_leaf,
    require,
    verify_positive_profile,
    verify_public_proof,
    version_checks,
)
from armor_mldsa_crl_interop import configure_crl_ca, generate_crl, revoke_leaf

ROTATION_ORDER = ("A", "B", "A", "C")


def check_rotation_rejection(
    result: subprocess.CompletedProcess[bytes],
    expected_error: str,
    encoded_input: bytes,
    label: str,
) -> None:
    require(result.returncode == 1 and result.stdout == b"", f"rotation runner produced output for rejected {label}")
    match = re.fullmatch(rb"armor_mldsa_rotation: ([A-Za-z][A-Za-z0-9]*)\n", result.stderr)
    require(match is not None, f"rotation runner did not return one sanitized typed error for {label}")
    actual_error = match.group(1).decode("ascii")
    require(actual_error == expected_error, f"unexpected rotation runner error for {label}: {actual_error}")
    for offset in range(0, len(encoded_input) - 53, 54):
        seed_hex = encoded_input[offset + 22:offset + 54].hex().encode("ascii")
        require(seed_hex not in result.stderr.lower(), f"rotation runner exposed private material for {label}")


def rotation_result(
    runner: Path,
    role: str,
    scheme: str,
    ca: dict[str, Path],
    leaves: dict[str, dict[str, Path]],
    encoded_input: bytes,
    crls: tuple[Path, Path] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    args: list[object] = [
        runner,
        role,
        scheme,
        ca["der"],
        leaves["A"]["der"],
        leaves["B"]["der"],
        leaves["C"]["der"],
    ]
    if crls is not None:
        args.extend(("--crl", crls[0], crls[1]))
    return invoke(*args, input_bytes=encoded_input)


def verify_invalid_proof(
    openssl: str,
    java: str,
    classes: Path,
    scheme: str,
    leaf: dict[str, Path],
    message_path: Path,
    signature_path: Path,
) -> None:
    public_pem = signature_path.with_suffix(".pub.pem")
    command(openssl, "x509", "-in", leaf["pem"], "-pubkey", "-noout", "-out", public_pem)
    openssl_result = invoke(
        openssl,
        "pkeyutl",
        "-verify",
        "-rawin",
        "-pkeyopt",
        "context-string:",
        "-pubin",
        "-inkey",
        public_pem,
        "-in",
        message_path,
        "-sigfile",
        signature_path,
    )
    check_openssl_invalid_verdict(openssl_result, scheme)
    java_result = invoke(
        java,
        "-cp",
        classes,
        "ArmorMldsaVerify",
        scheme,
        leaf["der"],
        message_path,
        signature_path,
    )
    check_jdk_invalid_verdict(java_result)


def check_openssl_invalid_verdict(result: subprocess.CompletedProcess[bytes], scheme: str) -> None:
    expected_error = (
        rb"[0-9A-Fa-f]{16}:error:030000EA:digital envelope routines:EVP_DigestVerify:"
        rb"provider signature failure:crypto/evp/m_sigver\.c:\d+:"
        + SCHEMES[scheme][0].encode("ascii")
        + rb" digest_verify:\n"
    )
    require(
        result.returncode == 1
        and result.stdout == b"Signature Verification Failure\n"
        and re.fullmatch(expected_error, result.stderr) is not None,
        "OpenSSL did not report the specific invalid-signature verdict",
    )


def check_jdk_invalid_verdict(result: subprocess.CompletedProcess[bytes]) -> None:
    require(
        result.returncode == 1 and result.stdout == b"INVALID\n" and result.stderr == b"",
        "JDK25-SUN did not report the specific invalid-signature verdict",
    )


def run_rotation_case(
    runner: Path,
    openssl: str,
    java: str,
    classes: Path,
    scheme: str,
    role: str,
    ca: dict[str, Path],
    keys: dict[str, dict[str, object]],
    leaves: dict[str, dict[str, Path]],
    work: Path,
    crls: tuple[Path, Path],
) -> tuple[int, int, int]:
    seed_input = b"".join(keys[generation]["encoded"] for generation in ("A", "B", "C"))
    result = rotation_result(runner, role, scheme, ca, leaves, seed_input, crls)
    signature_size = SCHEMES[scheme][2]
    require(result.returncode == 0, f"rotation runner rejected valid {role}/{scheme} credentials")
    require(result.stderr == b"", f"rotation runner wrote diagnostics for valid {role}/{scheme} credentials")
    require(
        len(result.stdout) == 4 * signature_size,
        f"rotation runner did not return four raw {role}/{scheme} signatures",
    )

    transcript = (FIXTURES / "transcript.bin").read_bytes()
    message_path = work / f"{role}.{scheme}.sha256.cv-input.bin"
    message_path.write_bytes(certificate_verify_input(role, "sha256", transcript))
    rollback_message_path = work / f"{role}.{scheme}.sha256.after-rollback.cv-input.bin"
    rollback_message_path.write_bytes(
        certificate_verify_input(role, "sha256", transcript + b" after rollback"),
    )
    signature_paths: list[Path] = []
    signatures = [
        result.stdout[index * signature_size:(index + 1) * signature_size]
        for index in range(4)
    ]
    for index, generation in enumerate(ROTATION_ORDER):
        signature_path = work / f"{role}.{scheme}.rotation-{index}.sig"
        signature_path.write_bytes(signatures[index])
        signature_paths.append(signature_path)
        verify_public_proof(
            openssl,
            java,
            classes,
            scheme,
            leaves[generation],
            rollback_message_path if index == 2 else message_path,
            signatures[index],
            signature_path,
        )

    invalid_count = 0
    for index, expected_generation in enumerate(ROTATION_ORDER):
        for wrong_generation in ("A", "B", "C"):
            if wrong_generation == expected_generation:
                continue
            verify_invalid_proof(
                openssl,
                java,
                classes,
                scheme,
                leaves[wrong_generation],
                rollback_message_path if index == 2 else message_path,
                signature_paths[index],
            )
            invalid_count += 1

    # Swap the A proofs across their two transcript inputs. Both independent
    # verifiers must reject each proof under A's correct public key.
    verify_invalid_proof(
        openssl,
        java,
        classes,
        scheme,
        leaves["A"],
        rollback_message_path,
        signature_paths[0],
    )
    verify_invalid_proof(
        openssl,
        java,
        classes,
        scheme,
        leaves["A"],
        message_path,
        signature_paths[2],
    )
    return len(signatures), invalid_count, 2


def input_rejection_checks(
    runner: Path,
    role: str,
    scheme: str,
    ca: dict[str, Path],
    keys: dict[str, dict[str, object]],
    leaves: dict[str, dict[str, Path]],
) -> int:
    encoded_input = b"".join(keys[generation]["encoded"] for generation in ("A", "B", "C"))
    # Error names are part of the runner contract: no proof bytes or generic
    # failure is accepted as evidence that malformed input was rejected.
    checks = (
        ("truncated stdin", encoded_input[:-1], "InvalidPrivateKeyInfo"),
        ("extra stdin", encoded_input + b"\x00", "InvalidPrivateKeyInfo"),
        (
            "wrong B key/certificate pair",
            keys["A"]["encoded"] + keys["C"]["encoded"] + keys["C"]["encoded"],
            "PublicKeyMismatch",
        ),
    )
    for label, candidate, expected_error in checks:
        result = rotation_result(runner, role, scheme, ca, leaves, candidate)
        check_rotation_rejection(result, expected_error, candidate, label)
    return len(checks)


def reversed_crl_input_check(
    runner: Path,
    role: str,
    scheme: str,
    ca: dict[str, Path],
    keys: dict[str, dict[str, object]],
    leaves: dict[str, dict[str, Path]],
    clean_crl: Path,
    revoked_a_crl: Path,
) -> None:
    encoded_input = b"".join(keys[generation]["encoded"] for generation in ("A", "B", "C"))
    result = rotation_result(
        runner,
        role,
        scheme,
        ca,
        leaves,
        encoded_input,
        (revoked_a_crl, clean_crl),
    )
    check_rotation_rejection(result, "WithdrawnCredential", encoded_input, "reversed CRL inputs")


def negative_control_checks() -> None:
    def must_reject(action: Callable[[], None], label: str) -> None:
        try:
            action()
        except HarnessFailure:
            return
        raise HarnessFailure(f"negative control passed unexpectedly: {label}")

    mock_internal_error = subprocess.CompletedProcess(
        (), 1, b"", b"armor_mldsa_rotation: Internal\n",
    )
    must_reject(
        lambda: check_rotation_rejection(mock_internal_error, "InvalidPrivateKeyInfo", b"", "mock internal error"),
        "internal runner error",
    )
    must_reject(
        lambda: check_openssl_invalid_verdict(
            subprocess.CompletedProcess((), 1, b"tool failure\n", b"provider error\n"),
            "mldsa44",
        ),
        "OpenSSL tool error",
    )
    must_reject(
        lambda: check_jdk_invalid_verdict(
            subprocess.CompletedProcess((), 1, b"", b"java.lang.Exception: tool failure\n"),
        ),
        "JDK tool error",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", required=True, type=Path, help="next-major Armor ML-DSA rotation runner")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5+ executable")
    args = parser.parse_args()
    runner = args.runner.resolve()
    require(runner.is_file() and os.access(runner, os.X_OK), "rotation runner executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    negative_control_checks()

    java = "java"
    javac = "javac"
    cache = Path(__file__).resolve().parents[1] / ".zig-cache"
    old_umask = os.umask(0o077)
    try:
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-rotation-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            openssl_version, java_version = version_checks(openssl, java, javac)
            classes = work / "classes"
            classes.mkdir(mode=0o700)
            command(javac, "-d", classes, JAVA_SOURCE)

            all_seeds: set[bytes] = set()
            all_leaf_der: set[bytes] = set()
            key_count = 0
            leaf_count = 0
            positive_count = 0
            negative_count = 0
            transcript_rejection_count = 0
            rejection_count = 0
            crl_scenario_count = 0
            reversed_crl_rejection_count = 0
            for role in ROLES:
                for scheme in SCHEMES:
                    ca = create_ca(
                        openssl,
                        work,
                        f"root-{role}-{scheme}",
                        f"/CN=Onyx Server Armor ML-DSA Rotation {role} {scheme} Test CA",
                        with_ski=True,
                    )
                    configure_crl_ca(openssl, ca)
                    keys: dict[str, dict[str, object]] = {}
                    leaves: dict[str, dict[str, Path]] = {}
                    for generation in ("A", "B", "C"):
                        label = f"{role}-{scheme}-{generation}"
                        key = generate_seed_only_key(openssl, work, scheme, label)
                        require(key["seed"] not in all_seeds, "generated ML-DSA private keys are not all distinct")
                        all_seeds.add(key["seed"])
                        keys[generation] = key
                        key_count += 1
                        leaf = issue_leaf(openssl, work, ca, key, label, role)
                        verify_positive_profile(openssl, ca, leaf, role)
                        leaf_der = leaf["der"].read_bytes()
                        require(leaf_der not in all_leaf_der, "generated ML-DSA leaf certificates are not all distinct")
                        all_leaf_der.add(leaf_der)
                        leaves[generation] = leaf
                        leaf_count += 1

                    clean_crl = generate_crl(
                        openssl, ca, work, f"{role}-{scheme}-clean", days=1,
                    )
                    revoke_leaf(openssl, ca, leaves["A"])
                    revoked_a_crl = generate_crl(
                        openssl, ca, work, f"{role}-{scheme}-revoked-a", days=1,
                    )
                    clean_crl_der = Path(clean_crl["der"])
                    revoked_a_crl_der = Path(revoked_a_crl["der"])
                    case_positive, case_negative, case_transcript_rejections = run_rotation_case(
                        runner,
                        openssl,
                        java,
                        classes,
                        scheme,
                        role,
                        ca,
                        keys,
                        leaves,
                        work,
                        (clean_crl_der, revoked_a_crl_der),
                    )
                    crl_scenario_count += 1
                    positive_count += case_positive
                    negative_count += case_negative
                    transcript_rejection_count += case_transcript_rejections
                    if role == "server" and scheme == "mldsa65":
                        reversed_crl_input_check(
                            runner,
                            role,
                            scheme,
                            ca,
                            keys,
                            leaves,
                            clean_crl_der,
                            revoked_a_crl_der,
                        )
                        reversed_crl_rejection_count += 1
                        rejection_count += input_rejection_checks(
                            runner, role, scheme, ca, keys, leaves,
                        )

            require(key_count == 18 and len(all_seeds) == 18, "not all 18 private keys were unique")
            require(leaf_count == 18 and len(all_leaf_der) == 18, "not all 18 leaf certificates were unique")
            require(positive_count == 24, "rotation did not produce the expected 24 valid proofs")
            require(negative_count == 48, "rotation did not reject every cross-generation proof")
            require(transcript_rejection_count == 12, "rotation did not reject both A transcript swaps for every role/scheme")
            require(rejection_count == 3, "rotation input rejection checks did not all run")
            require(crl_scenario_count == 6, "rotation did not complete all six CRL scenarios")
            require(reversed_crl_rejection_count == 1, "reversed CRL rejection check did not run")
            print(openssl_version)
            print(java_version)
            print(f"PASS generated distinct private PKI material: keys={key_count}; leaves={leaf_count}")
            print(
                f"PASS next-major A/B/A/C legacy-registry proof matrix: {positive_count} valid proofs; "
                f"OpenSSL={positive_count}; JDK25-SUN={positive_count}"
            )
            print(
                f"PASS cross-generation rejection: {negative_count} invalid pairs; "
                f"OpenSSL={negative_count}; JDK25-SUN={negative_count}"
            )
            print(
                f"PASS A transcript-swap rejection: {transcript_rejection_count} wrong-transcript pairs; "
                f"each checked by OpenSSL and JDK25-SUN"
            )
            print(f"PASS typed runner input rejections: {rejection_count}")
            print(
                f"PASS independent CRL registry scenarios: {crl_scenario_count}; "
                "A withdrew, B signed, and C stayed staged in each case"
            )
            print(f"PASS reversed CRL input rejection: {reversed_crl_rejection_count} WithdrawnCredential with no proof bytes")
            print("PASS private PKI files and runner inputs remained in a private temporary directory")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (HarnessFailure, OSError, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA rotation interop: {exc}")
