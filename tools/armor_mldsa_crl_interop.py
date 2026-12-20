#!/usr/bin/env python3
"""Exercise Armor ML-DSA CRL policy with disposable local Ed25519 PKI.

    python3 -B tools/armor_mldsa_crl_interop.py \
        --server /path/to/armor_mldsa_server \
        --client /path/to/armor_mldsa_client [--openssl openssl]

Every credential, CRL, log, and test peer is private and temporary under
.zig-cache. TLS traffic stays on loopback. Zig private keys are supplied only
on stdin; this harness never prints their bytes.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_mldsa_client_interop as client_peer
import armor_mldsa_server_interop as server_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
GROUP = "X25519MLKEM768"
SUITE = "TLS_AES_128_GCM_SHA256"
SERVER_ECHO = server_peer.ECHO
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
)

# The test requires values wider than a machine word. This value is 81 bits,
# well within RFC 5280's 20-octet CRLNumber bound and Onyx's u160 policy.
FIRST_CRL_NUMBER = (1 << 80) + 1


def check(condition: bool, reason: str, detail: str = "") -> None:
    pq.check(condition, reason, detail)


def configure_crl_ca(
    openssl: str,
    ca: dict[str, Path],
    first_number: int = FIRST_CRL_NUMBER,
) -> None:
    """Enable OpenSSL's CA database-backed CRL counter and direct Ed25519 CRLs.

    This helper is public to the rotation interop harness so both acceptance
    tools use the same real OpenSSL CRL construction path.
    """
    check(first_number > 0 and first_number.bit_length() <= 159,
          "fixture CRL number is outside RFC 5280 / u160 bounds")
    config = ca["config"]
    source = config.read_text(encoding="ascii")
    anchor = "copy_extensions = none\n"
    check(source.count(anchor) == 1, "local CA configuration shape changed")
    source = source.replace(
        anchor,
        anchor
        + "default_crl_days = 7\n"
        + "crlnumber = $dir/crlnumber\n"
        + "crl_extensions = crl_ext\n",
    )
    source += "\n[ crl_ext ]\n" "authorityKeyIdentifier = keyid:always\n"
    config.write_text(source, encoding="ascii")
    hex_digits = ((first_number.bit_length() + 7) // 8) * 2
    (ca["dir"] / "crlnumber").write_text(f"{first_number:0{hex_digits}x}\n", encoding="ascii")

    ca_text = mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout", "-text").decode(
        "ascii", "replace",
    )
    check("X509v3 Subject Key Identifier:" in ca_text,
          "OpenSSL-generated Ed25519 CA omitted its Subject Key Identifier")
    check("X509v3 Key Usage: critical" in ca_text and "CRL Sign" in ca_text,
          "OpenSSL-generated Ed25519 CA lacks cRLSign")


def revoke_leaf(openssl: str, ca: dict[str, Path], leaf: dict[str, Path]) -> None:
    """Add a local temporary leaf to this CA database's revocation set."""
    mldsa.command(openssl, "ca", "-batch", "-config", ca["config"], "-revoke", leaf["pem"])


def generate_crl(
    openssl: str,
    ca: dict[str, Path],
    work: Path,
    name: str,
    *,
    extension_section: str = "crl_ext",
    config: Path | None = None,
    last_update: str | None = None,
    next_update: str | None = None,
    days: int | None = None,
    verify_cert: Path | None = None,
) -> dict[str, Path | int]:
    """Generate a signed PEM/DER CRL through OpenSSL's real `ca -gencrl`."""
    pem = work / f"{name}.crl.pem"
    der = work / f"{name}.crl.der"
    command: list[object] = [
        openssl, "ca", "-batch", "-gencrl", "-config", config or ca["config"],
        "-crlexts", extension_section, "-out", pem,
    ]
    if last_update is not None:
        command.extend(("-crl_lastupdate", last_update))
    if next_update is not None:
        command.extend(("-crl_nextupdate", next_update))
    if days is not None:
        command.extend(("-crldays", str(days)))
    mldsa.command(*command)
    mldsa.command(openssl, "crl", "-in", pem, "-outform", "DER", "-out", der)
    raw = der.read_bytes()
    check(raw.startswith(b"\x30") and len(raw) > 64, "OpenSSL emitted an empty or non-DER CRL")
    text = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-text", "-noout").decode(
        "ascii", "replace",
    )
    check("Version 2 (0x1)" in text and "Signature Algorithm: ED25519" in text,
          "OpenSSL CRL was not direct Ed25519-signed X.509 v2", text)
    number_result = mldsa.invoke(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-crlnumber")
    number_text = (number_result.stdout + number_result.stderr).decode("ascii", "replace")
    match = re.search(r"(?mi)^\s*crlNumber=0x?([0-9a-f]+)\s*$", number_text)
    number = int(match.group(1), 16) if number_result.returncode == 0 and match is not None else 0
    if extension_section != "crl_no_aki":
        aki_match = re.search(
            r"(?ms)^\s*X509v3 Authority Key Identifier:\s*\n\s*([0-9A-Fa-f:]+)\s*$", text,
        )
        ski = mldsa.extension_value(openssl, ca["cert"], "subjectKeyIdentifier").replace(":", "").lower()
        check("X509v3 Authority Key Identifier:" in text and aki_match is not None and
              aki_match.group(1).replace(":", "").lower() == ski,
              "OpenSSL CRL omitted its AuthorityKeyIdentifier", text)
    if extension_section == "crl_no_aki":
        check("X509v3 Authority Key Identifier:" not in text,
              "missing-AKI CRL unexpectedly carried AuthorityKeyIdentifier", text)
    numberless = config is not None and "crlnumber = $dir/crlnumber\n" not in config.read_text(encoding="ascii")
    if numberless:
        check(number_result.returncode != 0 or match is None,
              "numberless CRL unexpectedly carried CRLNumber", number_text)
    else:
        check(number_result.returncode == 0 and match is not None,
              "OpenSSL CRL omitted its mandatory CRLNumber", number_text)
        check(number.bit_length() <= 159, "CRLNumber exceeded the RFC 5280 20-octet bound")
    if "partial" in extension_section:
        check("X509v3 Issuing Distribution Point:" in text,
              "partial-CRL fixture omitted its scope-limiting extension", text)
    else:
        check("X509v3 Issuing Distribution Point:" not in text,
              "positive CRL unexpectedly carried an issuingDistributionPoint", text)
    if verify_cert is not None:
        verify = mldsa.invoke(openssl, "crl", "-in", der, "-inform", "DER", "-verify",
                              "-CAfile", verify_cert, "-noout")
        check(verify.returncode == 0, "OpenSSL did not verify the CRL against its issuing CA",
              (verify.stdout + verify.stderr).decode("ascii", "replace"))
    return {"pem": pem, "der": der, "number": number}


def write_crl_profile(ca: dict[str, Path], section: str, entries: tuple[str, ...]) -> None:
    config = ca["config"]
    source = config.read_text(encoding="ascii")
    source += f"\n[ {section} ]\n" + "\n".join(entries) + "\n"
    config.write_text(source, encoding="ascii")


def config_without_crlnumber(ca: dict[str, Path], work: Path) -> Path:
    source = ca["config"].read_text(encoding="ascii")
    check(source.count("crlnumber = $dir/crlnumber\n") == 1,
          "local CA configuration lacked its one CRL counter setting")
    source = source.replace("crlnumber = $dir/crlnumber\n", "")
    copy = work / "ca-without-crlnumber.cnf"
    copy.write_text(source, encoding="ascii")
    return copy


def ca_with_restricted_key_usage(openssl: str, ca: dict[str, Path], work: Path) -> dict[str, Path]:
    """Reissue the same CA identity/key without cRLSign, for one negative case."""
    cert = work / "ca-without-crlsign.pem"
    der = work / "ca-without-crlsign.der"
    mldsa.command(
        openssl, "req", "-x509", "-key", ca["key"], "-out", cert,
        "-days", "30", "-subj", "/CN=Onyx Armor ML-DSA CRL Interop CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-addext", "subjectKeyIdentifier=hash",
    )
    mldsa.command(openssl, "x509", "-in", cert, "-outform", "DER", "-out", der)
    text = mldsa.command(openssl, "x509", "-in", cert, "-noout", "-text").decode("ascii", "replace")
    check("Subject Key Identifier:" in text and "Certificate Sign" in text and "CRL Sign" not in text,
          "restricted issuer control did not preserve the CA key while removing cRLSign")
    return {"cert": cert, "der": der}


def make_credentials(openssl: str, work: Path) -> tuple[dict[str, Path], dict[str, dict[str, object]]]:
    ca = mldsa.create_ca(
        openssl, work, "ed25519-crl-root", "/CN=Onyx Armor ML-DSA CRL Interop CA", with_ski=True,
    )
    configure_crl_ca(openssl, ca)
    identities: dict[str, dict[str, object]] = {}
    for scheme in SCHEMES:
        pair: dict[str, object] = {}
        for generation in ("a", "b"):
            for role in ("server", "client"):
                key = mldsa.generate_seed_only_key(
                    openssl, work, scheme, f"{role}-{scheme}-{generation}",
                )
                leaf = mldsa.issue_leaf(
                    openssl,
                    work,
                    ca,
                    key,
                    f"{role}-{scheme}-{generation}",
                    role,
                    san="localhost" if role == "server" else "client.armor.test",
                )
                if role == "client":
                    mldsa.verify_positive_profile(openssl, ca, leaf, role)
                else:
                    check(mldsa.extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
                          "server leaf is not CA:FALSE")
                    check(mldsa.extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
                          "server leaf lacks digitalSignature-only key usage")
                    check(mldsa.extension_value(openssl, leaf["pem"], "extendedKeyUsage") ==
                          "TLS Web Server Authentication", "server leaf EKU is not exact")
                    check(mldsa.extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:localhost",
                          "server leaf SAN is not exactly localhost")
                    mldsa.command(openssl, "verify", "-CAfile", ca["cert"], "-purpose", "sslserver", leaf["pem"])
                pair[f"key_{role}_{generation}"] = key
                pair[f"{role}_{generation}"] = leaf
        identities[scheme] = pair
    return ca, identities


def server_args(
    executable: Path,
    scheme: str,
    action: str,
    root_der: Path,
    leaf_a_der: Path,
    *,
    leaf_b_der: Path | None = None,
    crl: tuple[Path, int] | None = None,
    refresh_crl: tuple[Path, int] | None = None,
) -> tuple[str, ...]:
    args = [str(executable), scheme, action, str(root_der), str(leaf_a_der)]
    if leaf_b_der is not None:
        args.append(str(leaf_b_der))
    if crl is not None:
        args.extend(("--crl", str(crl[0]), str(crl[1])))
    if refresh_crl is not None:
        args.extend(("--refresh-crl", str(refresh_crl[0]), str(refresh_crl[1])))
    return tuple(args)


def server_failure(
    executable: Path,
    scheme: str,
    root_der: Path,
    leaf_der: Path,
    key: dict[str, object],
    *,
    label: str,
    expected: str,
    crl: tuple[Path, int] | None,
) -> None:
    encoded = key["encoded"]
    assert isinstance(encoded, bytes)
    try:
        result = subprocess.run(
            server_args(executable, scheme, "stable", root_der, leaf_der, crl=crl),
            input=encoded,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=3,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Armor server did not reject invalid CRL before opening its listener") from exc
    actual = result.stdout.decode("ascii", "replace").strip()
    check(result.returncode == 1 and result.stdout == f"armor_mldsa_server: {expected}\n".encode("ascii"),
          f"{label}: expected server error {expected}, got {actual or result.returncode}",
          result.stdout.decode("ascii", "replace"))
    seed_hex = encoded[-32:].hex().encode("ascii")
    check(seed_hex not in result.stdout.lower(), "Armor server exposed seed material in its refusal")


def client_preconnect_failure(
    executable: Path,
    scheme: str,
    server_root_der: Path,
    client_root_der: Path,
    leaf: dict[str, Path],
    key: dict[str, object],
    *,
    crl: tuple[Path, int] | None,
    expected: str,
    label: str,
) -> None:
    # A live local sentinel proves policy refusal occurred before connect.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.2)
        addr = f"127.0.0.1:{listener.getsockname()[1]}"
        encoded = key["encoded"]
        assert isinstance(encoded, bytes)
        try:
            client_peer.client_result(
                executable, scheme, addr, 1, server_root_der, client_root_der,
                leaf["der"], encoded, success=False, expected_error=expected, crl=crl,
            )
        except RuntimeError as exc:
            raise RuntimeError(f"{label}: expected client error {expected}; {exc}") from exc
        try:
            connection, _ = listener.accept()
        except socket.timeout:
            pass
        else:
            connection.close()
            raise RuntimeError("Armor client connected before rejecting its configured CRL")


def server_accepted_case(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    scheme: str,
    generation: str,
    identity: dict[str, object],
    crl: tuple[Path, int],
    *,
    hrr: bool = False,
) -> None:
    key = identity[f"key_server_{generation}"]
    leaf = identity[f"server_{generation}"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"server-positive-{scheme}-{generation}-{hrr}.log"
    client_log = work / f"server-positive-{scheme}-{generation}-{hrr}.openssl.log"
    with server_peer.server_process(
        executable, scheme, "stable", ca["der"], leaf["der"], key["encoded"], server_log,
        crl=crl,
    ) as (proc, addr):
        server_peer.openssl_echo(
            openssl, addr, ca["cert"], SUITE, hrr, leaf["der"], scheme, client_log,
        )
        listener = server_peer.server_result(
            proc, server_log, (server_peer.pass_line(scheme, hrr, "A", len(SERVER_ECHO)),),
        )
        check(listener.startswith("LISTENING 127.0.0.1:"), "server listener was not loopback")


def client_accepted_case(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    scheme: str,
    generation: str,
    identity: dict[str, object],
    crl: tuple[Path, int],
    *,
    refresh_crl: tuple[Path, int] | None = None,
) -> None:
    key = identity[f"key_client_{generation}"]
    leaf = identity[f"client_{generation}"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    hrr = refresh_crl is not None
    server_log = work / f"client-positive-{scheme}-{generation}-{hrr}.openssl.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *client_peer.openssl_server_args(
            openssl, addr, server_identity, ca["cert"], SUITE,
            request_client=True, client_sigalgs=client_peer.CLIENT_SIGALGS_ALL,
        ),
    ) as peer:
        pq.until(peer, server_log, b"ACCEPT")
        encoded = key["encoded"]
        assert isinstance(encoded, bytes)
        client_peer.client_result(
            executable, scheme, addr, 0 if hrr else 1, server_root_der,
            ca["der"], leaf["der"], encoded, success=True, crl=crl,
            refresh_crl=refresh_crl,
        )
        try:
            status = peer.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL did not finish the Armor client CRL echo") from exc
        check(status == 0, "OpenSSL did not accept the verified client CRL echo",
              server_log.read_text(encoding="ascii", errors="replace"))
    trace = server_log.read_bytes()
    client_peer.check_client_flight(trace, scheme, leaf["der"], hrr)
    peer_inner = client_peer.inner_content_blocks(trace, b"<<<")
    check(any(content_type == b"\x17" for _, content_type in peer_inner),
          "OpenSSL trace omitted the client's application-data request")
    check(client_peer.handshake_header_positions(trace, b">>>", b"Finished") and
          client_peer.handshake_header_positions(trace, b"<<<", b"Finished"),
          "OpenSSL trace did not prove both Finished messages")


def hrr_client_refusal(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    scheme: str,
    identity: dict[str, object],
    clean: tuple[Path, int],
    updated: tuple[Path, int],
) -> None:
    key = identity["key_client_a"]
    leaf = identity["client_a"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"client-refresh-revoked-{scheme}.openssl.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *client_peer.openssl_server_args(
            openssl, addr, server_identity, ca["cert"], SUITE,
            request_client=True, client_sigalgs=client_peer.CLIENT_SIGALGS_ALL,
        ),
    ) as peer:
        pq.until(peer, server_log, b"ACCEPT")
        encoded = key["encoded"]
        assert isinstance(encoded, bytes)
        client_peer.client_result(
            executable, scheme, addr, 0, server_root_der, ca["der"], leaf["der"], encoded,
            success=False, expected_error="WithdrawnCredential", crl=clean, refresh_crl=updated,
        )
        try:
            peer.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL peer did not observe the bounded client CRL refusal") from exc
    trace = server_log.read_bytes()
    hello_count = len(client_peer.handshake_blocks(trace, b"<<<", b"ClientHello"))
    server_hellos = client_peer.handshake_blocks(trace, b">>>", b"ServerHello")
    check(hello_count == 1 and len(server_hellos) == 1,
          "revoked client refresh did not stop after its first ClientHello and HRR")
    hrr_body = client_peer.handshake_body(server_hellos[0], 2)
    check(len(hrr_body) >= 34 and hrr_body[2:34] == HRR_RANDOM,
          "OpenSSL did not send the exact TLS 1.3 HelloRetryRequest random")
    client_peer.check_no_client_identity_flight(trace, "client revocation refresh")
    incoming_inner = client_peer.inner_content_blocks(trace, b"<<<")
    check(not any(content_type == b"\x17" for _, content_type in incoming_inner),
          "client revocation refresh sent application data")


def server_revoke_refresh_case(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    scheme: str,
    identity: dict[str, object],
    clean: tuple[Path, int],
    updated: tuple[Path, int],
) -> None:
    key = identity["key_server_a"]
    leaf = identity["server_a"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"server-refresh-revoked-{scheme}.server.log"
    client_log = work / f"server-refresh-revoked-{scheme}.openssl.log"
    with server_peer.server_process(
        executable, scheme, "revoke", ca["der"], leaf["der"], key["encoded"], server_log,
        crl=clean, refresh_crl=updated,
    ) as (proc, addr):
        with pq.process(
            client_log,
            *server_peer.openssl_client_args(openssl, addr, ca["cert"], SUITE, True),
        ) as peer:
            try:
                status = peer.wait(timeout=15)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("OpenSSL did not finish the bounded server CRL refresh refusal") from exc
            check(status != 0, "OpenSSL unexpectedly completed the revoked server handshake",
                  client_log.read_text(encoding="ascii", errors="replace"))
        trace = client_log.read_bytes()
        server_peer.check_openssl_hrr_failure(trace, trace.decode("ascii", "replace"))
        check(b"no peer certificate available" in trace and b"Cipher is (NONE)" in trace and
              b"CONNECTION ESTABLISHED" not in trace and SERVER_ECHO not in trace,
              "revoked server refresh exposed a peer certificate or application data",
              trace.decode("ascii", "replace"))
        listener = server_peer.server_result(
            proc, server_log, ("armor_mldsa_server: WithdrawnCredential",), 1,
        )
        check(listener.startswith("LISTENING 127.0.0.1:"), "server refresh listener was not loopback")


def make_negative_crls(openssl: str, work: Path, ca: dict[str, Path]) -> dict[str, dict[str, Path | int]]:
    negatives: dict[str, dict[str, Path | int]] = {}
    today = datetime.now(timezone.utc)
    expired_start = (today - timedelta(days=3)).strftime("%Y%m%d%H%M%SZ")
    expired_end = (today - timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
    future_start = (today + timedelta(days=3)).strftime("%Y%m%d%H%M%SZ")
    future_end = (today + timedelta(days=4)).strftime("%Y%m%d%H%M%SZ")
    negatives["expired"] = generate_crl(
        openssl, ca, work, "expired", last_update=expired_start, next_update=expired_end,
    )
    negatives["future"] = generate_crl(
        openssl, ca, work, "future", last_update=future_start, next_update=future_end,
    )

    wrong_issuer = mldsa.create_ca(
        openssl, work, "wrong-issuer-root", "/CN=Wrong CRL Issuer", with_ski=True,
    )
    configure_crl_ca(openssl, wrong_issuer, FIRST_CRL_NUMBER)
    negatives["wrong_issuer"] = generate_crl(openssl, wrong_issuer, work, "wrong-issuer")

    main_empty = generate_crl(openssl, ca, work, "badsig-source")
    badsig = work / "bad-signature.crl.der"
    mldsa.command(openssl, "crl", "-in", main_empty["pem"], "-outform", "DER", "-badsig", "-out", badsig)
    negatives["bad_signature"] = {"der": badsig, "number": int(main_empty["number"])}

    same_name_wrong_key = mldsa.create_ca(
        openssl, work, "wrong-aki-root", "/CN=Onyx Armor ML-DSA CRL Interop CA",
        with_ski=True,
    )
    configure_crl_ca(openssl, same_name_wrong_key, FIRST_CRL_NUMBER)
    negatives["wrong_aki"] = generate_crl(openssl, same_name_wrong_key, work, "wrong-aki")

    no_aki_section = "crl_no_aki"
    write_crl_profile(ca, no_aki_section, ())
    negatives["missing_aki"] = generate_crl(
        openssl, ca, work, "missing-aki", extension_section=no_aki_section,
    )

    no_number_section = "crl_no_number"
    write_crl_profile(ca, no_number_section, ("authorityKeyIdentifier = keyid:always",))
    no_number_config = config_without_crlnumber(ca, work)
    negatives["missing_number"] = generate_crl(
        openssl, ca, work, "missing-number", extension_section=no_number_section,
        config=no_number_config,
    )

    partial_section = "crl_partial"
    write_crl_profile(ca, partial_section, (
        "authorityKeyIdentifier = keyid:always",
        "issuingDistributionPoint = critical,@partial_idp",
    ))
    write_crl_profile(ca, "partial_idp", ("onlysomereasons = keyCompromise",))
    negatives["partial"] = generate_crl(
        openssl, ca, work, "partial", extension_section=partial_section,
    )

    return negatives


def negative_cases(
    server: Path,
    client: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
    server_root_der: Path,
    negatives: dict[str, dict[str, Path | int]],
) -> int:
    scheme = "mldsa65"
    identity = identities[scheme]
    server_key, server_leaf = identity["key_server_b"], identity["server_b"]
    client_key, client_leaf = identity["key_client_b"], identity["client_b"]
    assert isinstance(server_key, dict) and isinstance(server_leaf, dict)
    assert isinstance(client_key, dict) and isinstance(client_leaf, dict)
    bads = (
        ("expired", "CrlNotCurrent", ca["der"], ca["der"]),
        ("future", "CrlNotCurrent", ca["der"], ca["der"]),
        ("wrong_issuer", "CrlIssuerMismatch", ca["der"], ca["der"]),
        ("bad_signature", "BadSignature", ca["der"], ca["der"]),
        ("wrong_aki", "CrlAuthorityMismatch", ca["der"], ca["der"]),
        ("missing_aki", "CrlAuthorityMismatch", ca["der"], ca["der"]),
        ("missing_number", "UnsupportedCrlProfile", ca["der"], ca["der"]),
        ("partial", "UnsupportedCrlProfile", ca["der"], ca["der"]),
    )
    count = 0
    for name, error_name, server_ca_der, client_ca_der in bads:
        crl_path = negatives[name]["der"]
        assert isinstance(crl_path, Path)
        server_failure(
            server, scheme, server_ca_der, server_leaf["der"], server_key,
            label=name, expected=error_name, crl=(crl_path, 0),
        )
        client_preconnect_failure(
            client, scheme, server_root_der, client_ca_der, client_leaf, client_key,
            crl=(crl_path, 0), expected=error_name, label=name,
        )
        count += 2

    missing = work / "intentionally-missing.crl.der"
    server_failure(
        server, scheme, ca["der"], server_leaf["der"], server_key,
        label="missing CRL", expected="FileNotFound", crl=(missing, 0),
    )
    client_preconnect_failure(
        client, scheme, server_root_der, ca["der"], client_leaf, client_key,
        crl=(missing, 0), expected="FileNotFound", label="missing CRL",
    )
    count += 2

    restricted = ca_with_restricted_key_usage(openssl, ca, work)
    # Use a current, correctly signed CRL; the issuer's missing cRLSign must be
    # the first and only refusal reason.
    current = generate_crl(openssl, ca, work, "for-wrong-crlsign")
    server_failure(
        server, scheme, restricted["der"], server_leaf["der"], server_key,
        label="issuer without cRLSign", expected="CrlSigningNotAllowed", crl=(Path(current["der"]), 0),
    )
    # The client accepts a separate root DER and runs the same exact policy
    # before connecting to the local sentinel.
    client_preconnect_failure(
        client, scheme, server_root_der, restricted["der"], client_leaf, client_key,
        crl=(Path(current["der"]), 0), expected="CrlSigningNotAllowed", label="issuer without cRLSign",
    )
    count += 2
    return count


def version_checks(openssl: str, server: Path, client: Path) -> str:
    for label, executable in (("server", server), ("client", client)):
        check(executable.is_file() and os.access(executable, os.X_OK),
              f"Armor ML-DSA {label} executable is unavailable")
    output = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    try:
        version_token = client_peer.parse_openssl_version_token(output)
    except RuntimeError as exc:
        raise RuntimeError("CRL interoperability requires a supported OpenSSL version") from exc
    check(version_token in ("3.5.9", "4.1.1"),
          "CRL interoperability requires OpenSSL 3.5.9 or 4.1.1", output)
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    check(GROUP in groups, "OpenSSL lacks X25519MLKEM768")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check(all(mldsa.SCHEMES[scheme][0] in algorithms for scheme in SCHEMES),
          "OpenSSL lacks one or more ML-DSA parameter sets")
    return output.splitlines()[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="Armor ML-DSA server executable")
    parser.add_argument("--client", required=True, type=Path, help="Armor ML-DSA client executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    server = args.server.resolve()
    client = args.client.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        openssl_version = version_checks(openssl, server, client)
        print(openssl_version)
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-crl-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            ca, identities = make_credentials(openssl, work)
            clean = generate_crl(openssl, ca, work, "clean", verify_cert=ca["cert"])
            clean_number = int(clean["number"])
            clean_der = Path(clean["der"])
            check(clean_number == FIRST_CRL_NUMBER, "clean CRL did not start at the intended u160 number")
            clean_text = mldsa.command(openssl, "crl", "-in", clean_der, "-inform", "DER",
                                       "-text", "-noout").decode("ascii", "replace")
            check("X509v3 Authority Key Identifier:" in clean_text and
                  "X509v3 CRL Number:" in clean_text and "Revoked Certificates:" not in clean_text and
                  "X509v3 Issuing Distribution Point:" not in clean_text,
                  "clean full CRL omitted required extensions or unexpectedly restricted its scope", clean_text)

            pq_ca = pq.authority(openssl, work, "ML-DSA-65")
            pq_server_identity = pq.leaf(openssl, work, "ML-DSA-65", pq_ca)
            server_root_der = work / "mldsa-client-server-root.der"
            mldsa.command(openssl, "x509", "-in", pq_ca[0], "-outform", "DER", "-out", server_root_der)

            before_server = 0
            before_client = 0
            for scheme in SCHEMES:
                server_accepted_case(server, openssl, work, ca, scheme, "a", identities[scheme],
                                     (clean_der, clean_number))
                before_server += 1
                client_accepted_case(client, openssl, work, ca, pq_server_identity, server_root_der,
                                     scheme, "a", identities[scheme], (clean_der, clean_number))
                before_client += 1

            # Revoke every A leaf with one CA database update. Both roles and
            # all schemes retain the same accepted key input for the restart.
            for scheme in SCHEMES:
                for role in ("server", "client"):
                    leaf = identities[scheme][f"{role}_a"]
                    assert isinstance(leaf, dict)
                    revoke_leaf(openssl, ca, leaf)
            updated = generate_crl(openssl, ca, work, "revoked-a", verify_cert=ca["cert"])
            updated_number = int(updated["number"])
            updated_der = Path(updated["der"])
            check(updated_number == clean_number + 1,
                  "revocation CRL number did not advance exactly once")
            updated_text = mldsa.command(openssl, "crl", "-in", updated_der, "-inform", "DER",
                                         "-text", "-noout").decode("ascii", "replace")
            revoked_section = updated_text.split("Revoked Certificates:", 1)[-1]
            check(updated_text.count("Serial Number:") == 6 and "X509v3" not in revoked_section,
                  "updated CRL did not carry exactly six revoked leaves with no entry extensions", updated_text)

            after_server = 0
            after_client = 0
            for scheme in SCHEMES:
                identity = identities[scheme]
                key_a, leaf_a = identity["key_server_a"], identity["server_a"]
                client_key, client_leaf = identity["key_client_a"], identity["client_a"]
                assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
                assert isinstance(client_key, dict) and isinstance(client_leaf, dict)
                server_failure(
                    server, scheme, ca["der"], leaf_a["der"], key_a,
                    label=f"{scheme} revoked server A", expected="WithdrawnCredential",
                    crl=(updated_der, updated_number),
                )
                client_preconnect_failure(
                    client, scheme, server_root_der, ca["der"], client_leaf, client_key,
                    crl=(updated_der, updated_number), expected="WithdrawnCredential",
                    label=f"{scheme} revoked client A",
                )
                server_accepted_case(server, openssl, work, ca, scheme, "b", identity,
                                     (updated_der, updated_number), hrr=False)
                client_accepted_case(client, openssl, work, ca, pq_server_identity, server_root_der,
                                     scheme, "b", identity, (updated_der, updated_number))
                # A fresh client installs the newer non-revoking CRL after HRR;
                # B must still prove the exact leaf and complete the echo.
                client_accepted_case(client, openssl, work, ca, pq_server_identity, server_root_der,
                                     scheme, "b", identity, (clean_der, clean_number),
                                     refresh_crl=(updated_der, updated_number))
                server_revoke_refresh_case(server, openssl, work, ca, scheme, identity,
                                           (clean_der, clean_number), (updated_der, updated_number))
                hrr_client_refusal(client, openssl, work, ca, pq_server_identity, server_root_der,
                                   scheme, identity, (clean_der, clean_number), (updated_der, updated_number))
                after_server += 1
                after_client += 1

            # The old CRL is still inside its seven-day validity window, but
            # the independent operator floor has advanced beyond its number.
            old_floor_server = 0
            old_floor_client = 0
            for scheme in SCHEMES:
                identity = identities[scheme]
                server_failure(
                    server, scheme, ca["der"], identity["server_b"]["der"], identity["key_server_b"],
                    label=f"{scheme} server old CRL floor", expected="CrlNumberTooLow",
                    crl=(clean_der, updated_number),
                )
                client_preconnect_failure(
                    client, scheme, server_root_der, ca["der"], identity["client_b"], identity["key_client_b"],
                    crl=(clean_der, updated_number), expected="CrlNumberTooLow",
                    label=f"{scheme} client old CRL floor",
                )
                old_floor_server += 1
                old_floor_client += 1

            negatives = make_negative_crls(openssl, work, ca)
            negative_passes = negative_cases(
                server, client, openssl, work, ca, identities, server_root_der, negatives,
            )

        check(before_server == 3 and before_client == 3 and after_server == 3 and
              after_client == 3 and old_floor_server == 3 and old_floor_client == 3 and
              negative_passes == 20,
              "Armor ML-DSA CRL interop pass-count mismatch")
        print(
            "PASS Armor ML-DSA CRL acceptance: 3 server + 3 client verified echoes before revocation, "
            "3 server + 3 client verified B echoes after revoking A, 3 client verified HRR-refresh B "
            "echoes, 3 server + 3 client pre-listen/pre-connect floor refusals for old still-current "
            "CRL, 3 server + 3 client revocation refusals before listen/connect, 3 server withdrawals "
            "+ 3 client HRR refresh refusals, and 20 exact typed "
            "server/client CRL profile failures; clean and updated CRL numbers exceeded 64 bits"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA CRL interop: {exc}")
