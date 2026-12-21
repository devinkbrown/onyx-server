#!/usr/bin/env python3
"""Create and check disposable ML-DSA Armor certificate authorities.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_pq_authority.py \
        [--openssl /path/to/openssl]

The public helpers in this module create an ML-DSA CA, issue one ML-DSA
identity, and sign a direct CRL through OpenSSL's CA database. Callers keep
all fixture material under a private temporary directory in .zig-cache.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

import armor_mldsa_crl_interop as crl_peer
import armor_mldsa_sign_interop as mldsa

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = mldsa.SCHEMES
ROLES = {"server": "localhost", "client": "client.armor.test"}
FIRST_CRL_NUMBER = (1 << 80) + 1


def require(condition: bool, reason: str) -> None:
    mldsa.require(condition, reason)


def _validate_label(label: str) -> None:
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", label) is not None,
            "authority fixture label is invalid")


def _algorithm_text(openssl: str, cert: Path) -> tuple[str, list[str]]:
    text = mldsa.command(openssl, "x509", "-in", cert, "-noout", "-text").decode("ascii", "replace")
    public = re.search(r"(?mi)^\s*Public Key Algorithm: ([^\r\n]+)$", text)
    signatures = re.findall(r"(?mi)^\s*Signature Algorithm: ([^\r\n]+)$", text)
    require(public is not None, "certificate omitted its public-key algorithm")
    return public.group(1).strip(), [value.strip() for value in signatures]


def _issuer_algorithm(openssl: str, ca: dict[str, Path]) -> str:
    public_algorithm, _ = _algorithm_text(openssl, ca["cert"])
    supported = {parameters[0] for parameters in SCHEMES.values()}
    require(public_algorithm in supported, "issuer does not have a supported ML-DSA public key")
    return public_algorithm


def _verify_ca_profile(openssl: str, ca: dict[str, Path], scheme: str) -> None:
    algorithm = SCHEMES[scheme][0]
    text = mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout", "-text").decode(
        "ascii", "replace",
    )
    require("X509v3 Basic Constraints: critical" in text and "CA:TRUE" in text,
            "generated issuer is not marked critical CA:TRUE")
    require("X509v3 Key Usage: critical" in text and "Certificate Sign" in text and "CRL Sign" in text,
            "generated issuer lacks keyCertSign or cRLSign")
    require("X509v3 Subject Key Identifier:" in text,
            "generated issuer omitted its Subject Key Identifier")
    require("X509v3 Extended Key Usage" not in text,
            "generated issuer unexpectedly has an extended key usage")

    public_algorithm, signatures = _algorithm_text(openssl, ca["cert"])
    require(public_algorithm == algorithm, "generated issuer has the wrong ML-DSA public-key scheme")
    require(len(signatures) == 2 and all(value == algorithm for value in signatures),
            "generated issuer was not self-signed with its exact ML-DSA scheme")

    key_public = mldsa.command(openssl, "pkey", "-in", ca["key"], "-pubout")
    cert_public = mldsa.command(openssl, "x509", "-in", ca["cert"], "-pubkey", "-noout")
    require(key_public == cert_public, "generated issuer certificate does not match its ML-DSA key")
    verify = mldsa.command(
        openssl, "verify", "-CAfile", ca["cert"], "-check_ss_sig", ca["cert"],
    ).decode("ascii", "replace")
    require(verify.strip().endswith(": OK"), "OpenSSL did not independently verify the self-signed issuer")


def create_ca(openssl: str, work: Path, scheme: str, label: str) -> dict[str, Path]:
    """Create a self-signed ML-DSA CA and an OpenSSL CA database.

    The returned mapping matches ``armor_mldsa_sign_interop.create_ca``:
    ``key``, ``cert``, ``der``, ``config`` and ``dir``.
    """
    require(scheme in SCHEMES, "unsupported ML-DSA issuer scheme")
    _validate_label(label)
    directory = work / f"{label}-{scheme}-ca"
    directory.mkdir(mode=0o700)
    (directory / "newcerts").mkdir(mode=0o700)
    (directory / "index.txt").write_bytes(b"")
    (directory / "serial").write_text("01\n", encoding="ascii")
    key = directory / "ca.key.pem"
    cert = directory / "ca.pem"
    der = directory / "ca.der"
    mldsa.command(openssl, "genpkey", "-algorithm", SCHEMES[scheme][0], "-out", key)
    mldsa.command(
        openssl, "req", "-new", "-x509", "-key", key, "-out", cert, "-days", "3650",
        "-subj", f"/CN=Onyx Armor {SCHEMES[scheme][0]} {label} Issuer",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    )
    mldsa.command(openssl, "x509", "-in", cert, "-outform", "DER", "-out", der)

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
    ca = {"key": key, "cert": cert, "der": der, "config": config, "dir": directory}
    _verify_ca_profile(openssl, ca, scheme)
    return ca


def _verify_leaf_profile(openssl: str, ca: dict[str, Path], leaf: dict[str, Path], scheme: str, role: str) -> None:
    algorithm = SCHEMES[scheme][0]
    issuer_algorithm = _issuer_algorithm(openssl, ca)
    host = ROLES[role]
    require(mldsa.extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
            "generated identity is not CA:FALSE")
    require(mldsa.extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
            "generated identity does not have digitalSignature-only key usage")
    expected_eku = "TLS Web Server Authentication" if role == "server" else "TLS Web Client Authentication"
    require(mldsa.extension_value(openssl, leaf["pem"], "extendedKeyUsage") == expected_eku,
            "generated identity has the wrong role EKU")
    require(mldsa.extension_value(openssl, leaf["pem"], "subjectAltName") == f"DNS:{host}",
            "generated identity has the wrong role SAN")
    # Same-subject issuers can coexist during a key rollover. Check the
    # actual issued extension independently of the CA configuration.
    key_id = mldsa.extension_value(openssl, ca["cert"], "subjectKeyIdentifier")
    require(key_id and mldsa.extension_value(openssl, leaf["pem"], "authorityKeyIdentifier") == key_id,
            "generated identity did not identify its issuer key")
    public_algorithm, signatures = _algorithm_text(openssl, leaf["pem"])
    require(public_algorithm == algorithm, "generated identity has the wrong ML-DSA public-key scheme")
    require(len(signatures) == 2 and all(value == issuer_algorithm for value in signatures),
            "generated identity was not signed by the exact ML-DSA issuer scheme")
    purpose = "sslserver" if role == "server" else "sslclient"
    mldsa.command(
        openssl, "verify", "-CAfile", ca["cert"], "-purpose", purpose,
        "-verify_hostname", host, leaf["pem"],
    )


def issue_identity(
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    scheme: str,
    role: str,
    label: str,
) -> dict[str, object]:
    """Issue and verify a role-specific ML-DSA server or client identity."""
    require(scheme in SCHEMES, "unsupported ML-DSA identity scheme")
    require(role in ROLES, "unsupported ML-DSA identity role")
    _validate_label(label)
    key = mldsa.generate_seed_only_key(openssl, work, scheme, label)
    leaf = mldsa.issue_leaf(
        openssl, work, ca, key, label, role, san=ROLES[role], require_aki=True,
    )
    _verify_leaf_profile(openssl, ca, leaf, scheme, role)
    return {"leaf": leaf, "key": key}


def _configure_crl_ca(openssl: str, ca: dict[str, Path]) -> None:
    config = ca["config"].read_text(encoding="ascii")
    counter_line = "crlnumber = $dir/crlnumber\n"
    if counter_line not in config:
        crl_peer.configure_crl_ca(openssl, ca, FIRST_CRL_NUMBER)
        config = ca["config"].read_text(encoding="ascii")
    require(config.count(counter_line) == 1, "issuer CA database has an invalid CRL number configuration")
    require("crl_extensions = crl_ext\n" in config, "issuer CA database has no full-list extension profile")


def signed_crl(openssl: str, work: Path, ca: dict[str, Path], label: str) -> tuple[Path, int]:
    """Sign and verify a complete direct CRL using the issuer's CA database."""
    _validate_label(label)
    _configure_crl_ca(openssl, ca)
    counter = ca["dir"] / "crlnumber"
    try:
        expected_number = int(counter.read_text(encoding="ascii").strip(), 16)
    except (OSError, ValueError) as exc:
        raise mldsa.HarnessFailure("issuer CRL counter is unreadable") from exc
    require(expected_number > 0 and expected_number.bit_length() == 81,
            "issuer CRL counter is not a positive 81-bit value")

    pem = work / f"{label}.crl.pem"
    der = work / f"{label}.crl.der"
    mldsa.command(
        openssl, "ca", "-batch", "-gencrl", "-config", ca["config"],
        "-crlexts", "crl_ext", "-out", pem,
    )
    mldsa.command(openssl, "crl", "-in", pem, "-outform", "DER", "-out", der)
    raw = der.read_bytes()
    require(raw.startswith(b"\x30") and len(raw) > 64, "OpenSSL emitted an empty or non-DER CRL")
    text = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-text", "-noout").decode(
        "ascii", "replace",
    )
    algorithm = _issuer_algorithm(openssl, ca)
    signature_algorithms = re.findall(r"(?mi)^\s*Signature Algorithm: ([^\r\n]+)$", text)
    require(len(signature_algorithms) == 2 and all(value.strip() == algorithm for value in signature_algorithms),
            "CRL signature algorithm did not match its exact ML-DSA issuer scheme")
    require("Version 2 (0x1)" in text, "OpenSSL CRL is not an X.509 v2 list")
    require("X509v3 Issuing Distribution Point:" not in text and
            "X509v3 Delta CRL Indicator:" not in text,
            "OpenSSL emitted a scoped or delta CRL instead of a full direct list")

    ski = mldsa.extension_value(openssl, ca["cert"], "subjectKeyIdentifier").replace(":", "").lower()
    aki_match = re.search(
        r"(?ms)^\s*X509v3 Authority Key Identifier:\s*\n\s*([0-9A-Fa-f:]+)\s*$", text,
    )
    require(aki_match is not None and aki_match.group(1).replace(":", "").lower() == ski,
            "OpenSSL CRL omitted the exact issuer AuthorityKeyIdentifier")

    number_result = mldsa.invoke(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-crlnumber")
    number_text = (number_result.stdout + number_result.stderr).decode("ascii", "replace")
    match = re.search(r"(?mi)^\s*crlNumber=0x?([0-9a-f]+)\s*$", number_text)
    require(number_result.returncode == 0 and match is not None,
            "OpenSSL CRL omitted its mandatory CRLNumber")
    number = int(match.group(1), 16)
    require(number == expected_number and number > 0 and number.bit_length() == 81,
            "OpenSSL CRL number did not match the monotone positive 81-bit CA counter")

    issuer = mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout", "-subject", "-nameopt", "RFC2253")
    crl_issuer = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-issuer",
                               "-nameopt", "RFC2253")
    require(issuer.replace(b"subject=", b"", 1).strip() ==
            crl_issuer.replace(b"issuer=", b"", 1).strip(),
            "OpenSSL CRL issuer does not match the configured CA")
    verified = mldsa.invoke(
        openssl, "crl", "-in", der, "-inform", "DER", "-verify", "-CAfile", ca["cert"], "-noout",
    )
    verification_output = (verified.stdout + verified.stderr).decode("ascii", "replace")
    require(verified.returncode == 0 and "verify OK" in verification_output,
            "OpenSSL did not report successful CRL signature verification")
    return der, number


def self_test(openssl: str, work: Path) -> None:
    for issuer_scheme in SCHEMES:
        ca = create_ca(openssl, work, issuer_scheme, f"authority-{issuer_scheme}")
        identities = {
            (leaf_scheme, role): issue_identity(
                openssl, work, ca, leaf_scheme, role, f"{role}-{issuer_scheme}-{leaf_scheme}",
            )
            for leaf_scheme in SCHEMES
            for role in ROLES
        }
        first = signed_crl(openssl, work, ca, f"{issuer_scheme}-clean")
        first_text = mldsa.command(
            openssl, "crl", "-in", first[0], "-inform", "DER", "-text", "-noout",
        ).decode("ascii", "replace")
        require(first[1].bit_length() == 81, "initial direct CRL was not numbered with 81 bits")
        require("No Revoked Certificates." in first_text, "fresh CA database did not produce an empty full CRL")

        server_leaf = identities[("mldsa65", "server")]["leaf"]
        assert isinstance(server_leaf, dict)
        crl_peer.revoke_leaf(openssl, ca, server_leaf)
        second = signed_crl(openssl, work, ca, f"{issuer_scheme}-revoked")
        second_text = mldsa.command(
            openssl, "crl", "-in", second[0], "-inform", "DER", "-text", "-noout",
        ).decode("ascii", "replace")
        serial = mldsa.command(openssl, "x509", "-in", server_leaf["pem"], "-noout", "-serial").decode(
            "ascii", "replace",
        ).strip().split("=", 1)[1].lstrip("0").upper() or "0"
        require(second[1] == first[1] + 1, "OpenSSL CA database did not increment the CRL number")
        require("Revoked Certificates:" in second_text and
                re.search(rf"(?mi)^\s*Serial Number: 0*{re.escape(serial)}\s*$", second_text) is not None,
                "revoked identity was absent from the next direct CRL")
        print(f"PASS {issuer_scheme}: 3×3 issuer/leaf scheme matrix, server/client roles, CRL {second[1]}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    os.environ["OPENSSL_CONF"] = os.devnull
    old_umask = os.umask(0o077)
    try:
        version = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
        require(re.search(r"^OpenSSL (?:3\.5\.9|4\.1\.1)(?:\s|$)", version) is not None,
                "authority interop requires OpenSSL 3.5.9 or 4.1.1")
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-pq-authority-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            self_test(openssl, work)
        print(version)
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except mldsa.HarnessFailure as exc:
        print(f"armor_pq_authority: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
