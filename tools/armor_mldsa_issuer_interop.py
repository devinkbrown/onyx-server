#!/usr/bin/env python3
"""Exercise ML-DSA TLS with directly ECDSA P-256/SHA-256-issued leaves.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_mldsa_issuer_interop.py \
        --server /path/to/armor_mldsa_server \
        --client /path/to/armor_mldsa_client [--openssl openssl]

All PKI and traffic are disposable and local. TLS connections stay on
127.0.0.1; private seed-only PKCS#8 values go to Onyx executables over stdin.
No private-key material is printed or placed in command arguments.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_mldsa_client_interop as client_peer
import armor_mldsa_crl_interop as crl_peer
import armor_mldsa_server_interop as server_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
SCHEME_IDS = {"mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906}
GROUP = "X25519MLKEM768"
SUITE = "TLS_AES_128_GCM_SHA256"
SERVER_SIGALGS = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256"
CLIENT_SIGALGS = SERVER_SIGALGS
SERVER_ECHO = server_peer.ECHO
CLIENT_ECHO = client_peer.ECHO
CRL_NUMBER_OID_DER = bytes.fromhex("0603551d14")
FIRST_CRL_NUMBER = (1 << 159) - 2


def check(condition: bool, reason: str, detail: str = "") -> None:
    pq.check(condition, reason, detail)


def version_checks(openssl: str, server: Path, client: Path) -> str:
    for label, executable in (("server", server), ("client", client)):
        check(executable.is_file() and os.access(executable, os.X_OK),
              f"Armor ML-DSA {label} executable is unavailable")
    output = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    try:
        version = client_peer.parse_openssl_version_token(output)
    except RuntimeError as exc:
        raise RuntimeError("issuer interoperability requires supported OpenSSL") from exc
    check(version in ("3.5.9", "4.1.1"),
          "issuer interoperability requires OpenSSL 3.5.9 or 4.1.1", output)
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check(GROUP in groups, "OpenSSL lacks X25519MLKEM768")
    check(all(mldsa.SCHEMES[scheme][0] in algorithms for scheme in SCHEMES),
          "OpenSSL lacks one or more ML-DSA parameter sets")
    return output.splitlines()[0]


def p256_ca(openssl: str, work: Path) -> dict[str, Path]:
    ca = mldsa.create_ca(
        openssl, work, "ecdsa-p256-issuer", "/CN=Onyx Armor ML-DSA P-256 Issuer", with_ski=True,
    )
    mldsa.command(
        openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", ca["key"], "-out", ca["cert"], "-days", "3650",
        "-subj", "/CN=Onyx Armor ML-DSA P-256 Issuer", "-sha256",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    )
    mldsa.command(openssl, "x509", "-in", ca["cert"], "-outform", "DER", "-out", ca["der"])
    text = mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout", "-text").decode(
        "ascii", "replace",
    )
    check("X509v3 Basic Constraints: critical" in text and "CA:TRUE" in text,
          "P-256 issuer is not marked critical CA:TRUE")
    check("X509v3 Key Usage: critical" in text and "Certificate Sign" in text and "CRL Sign" in text,
          "P-256 issuer lacks keyCertSign or cRLSign")
    check("X509v3 Subject Key Identifier:" in text,
          "P-256 issuer omitted its explicit Subject Key Identifier")
    check(re.search(r"(?im)^\s*Signature Algorithm: ecdsa-with-SHA256$", text) is not None,
          "P-256 issuer was not self-signed with ECDSA/SHA-256")
    check("X509v3 Extended Key Usage" not in text,
          "P-256 issuer unexpectedly has an extended key usage")
    return ca


def make_direct_identities(
    openssl: str,
    work: Path,
    ca: dict[str, Path],
) -> dict[str, dict[str, object]]:
    identities: dict[str, dict[str, object]] = {}
    for scheme in SCHEMES:
        pair: dict[str, object] = {}
        for role in ("server", "client"):
            key = mldsa.generate_seed_only_key(openssl, work, scheme, f"direct-{role}-{scheme}")
            leaf = mldsa.issue_leaf(
                openssl, work, ca, key, f"direct-{role}-{scheme}", role,
                san="localhost" if role == "server" else "client.armor.test",
            )
            if role == "client":
                mldsa.verify_positive_profile(openssl, ca, leaf, role)
            else:
                check(mldsa.extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
                      "server leaf is not CA:FALSE")
                check(mldsa.extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
                      "server leaf does not have digitalSignature-only key usage")
                check(mldsa.extension_value(openssl, leaf["pem"], "extendedKeyUsage") ==
                      "TLS Web Server Authentication", "server leaf EKU is not exact")
                check(mldsa.extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:localhost",
                      "server leaf SAN is not exactly localhost")
                mldsa.command(
                    openssl, "verify", "-CAfile", ca["cert"], "-purpose", "sslserver", leaf["pem"],
                )
            text = mldsa.command(openssl, "x509", "-in", leaf["pem"], "-noout", "-text").decode(
                "ascii", "replace",
            )
            check(re.search(r"(?im)^\s*Signature Algorithm: ecdsa-with-SHA256$", text) is not None,
                  "ML-DSA leaf was not directly signed by its P-256/SHA-256 issuer")
            pair[f"key_{role}"] = key
            pair[role] = leaf
        identities[scheme] = pair
    return identities


def configure_p256_crl_counter(openssl: str, ca: dict[str, Path], first_number: int) -> None:
    check(first_number.bit_length() == 159 and len(first_number.to_bytes(20, "big")) == 20,
          "CRL fixture is not the intended 20-octet u160 boundary")
    config = ca["config"]
    source = config.read_text(encoding="ascii")
    anchor = "copy_extensions = none\n"
    check(source.count(anchor) == 1, "local P-256 CA configuration shape changed")
    source = source.replace(
        anchor,
        anchor + "default_crl_days = 7\n" + "crlnumber = $dir/crlnumber\n" +
        "crl_extensions = crl_ext\n",
    )
    source += "\n[ crl_ext ]\n" "authorityKeyIdentifier = keyid:always\n"
    config.write_text(source, encoding="ascii")
    (ca["dir"] / "crlnumber").write_text(f"{first_number:040x}\n", encoding="ascii")
    ca_text = mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout", "-text").decode(
        "ascii", "replace",
    )
    check("X509v3 Subject Key Identifier:" in ca_text and "CRL Sign" in ca_text,
          "P-256 issuer cannot sign CRLs")


def read_der_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    check(pos + 2 <= len(data), "CRL extension DER was truncated")
    tag = data[pos]
    first_length = data[pos + 1]
    cursor = pos + 2
    if first_length & 0x80:
        octets = first_length & 0x7F
        check(0 < octets <= 4 and cursor + octets <= len(data), "CRL extension DER length was invalid")
        length = int.from_bytes(data[cursor:cursor + octets], "big")
        cursor += octets
    else:
        length = first_length
    end = cursor + length
    check(end <= len(data), "CRL extension DER value was truncated")
    return tag, data[cursor:end], end


def check_crl_number_encoding(der: bytes, expected: int) -> None:
    offset = der.find(CRL_NUMBER_OID_DER)
    check(offset >= 0 and der.find(CRL_NUMBER_OID_DER, offset + 1) < 0,
          "signed CRL omitted or duplicated its CRLNumber extension")
    cursor = offset + len(CRL_NUMBER_OID_DER)
    if cursor < len(der) and der[cursor] == 0x01:
        _, _, cursor = read_der_tlv(der, cursor)
    tag, octets, _ = read_der_tlv(der, cursor)
    check(tag == 0x04, "CRLNumber extension was not wrapped as an X.509 extension value")
    integer_tag, integer, end = read_der_tlv(octets, 0)
    check(integer_tag == 0x02 and end == len(octets) and len(integer) == 20 and
          integer == expected.to_bytes(20, "big"),
          "CRLNumber was not encoded as the exact expected 20-octet integer")


def generate_p256_crl(
    openssl: str,
    ca: dict[str, Path],
    work: Path,
    name: str,
    expected_number: int,
    *,
    has_revocations: bool,
) -> tuple[Path, int]:
    pem = work / f"{name}.crl.pem"
    der = work / f"{name}.crl.der"
    mldsa.command(
        openssl, "ca", "-batch", "-gencrl", "-config", ca["config"],
        "-crlexts", "crl_ext", "-out", pem,
    )
    mldsa.command(openssl, "crl", "-in", pem, "-outform", "DER", "-out", der)
    raw = der.read_bytes()
    check(raw.startswith(b"\x30") and len(raw) > 64, "OpenSSL emitted an empty or non-DER CRL")
    text = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-text", "-noout").decode(
        "ascii", "replace",
    )
    check("Version 2 (0x1)" in text and "Signature Algorithm: ecdsa-with-SHA256" in text,
          "CRL was not direct ECDSA P-256/SHA-256-signed X.509 v2", text)
    number_result = mldsa.invoke(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-crlnumber")
    number_text = (number_result.stdout + number_result.stderr).decode("ascii", "replace")
    match = re.search(r"(?mi)^\s*crlNumber=0x?([0-9a-f]+)\s*$", number_text)
    number = int(match.group(1), 16) if number_result.returncode == 0 and match is not None else 0
    check(number_result.returncode == 0 and number == expected_number,
          "OpenSSL CRL counter did not produce the requested boundary value", number_text)
    check(number.bit_length() == 159, "CRLNumber did not use the intended 159-bit boundary")
    check_crl_number_encoding(raw, number)
    aki = re.search(
        r"(?ms)^\s*X509v3 Authority Key Identifier:\s*\n\s*([0-9A-Fa-f:]+)\s*$", text,
    )
    ski = mldsa.extension_value(openssl, ca["cert"], "subjectKeyIdentifier").replace(":", "").lower()
    check(aki is not None and aki.group(1).replace(":", "").lower() == ski,
          "signed CRL AuthorityKeyIdentifier did not match the P-256 issuer", text)
    check(("Revoked Certificates:" in text) is has_revocations,
          "CRL revocation contents did not match the fixture phase", text)
    verify = mldsa.invoke(
        openssl, "crl", "-in", der, "-inform", "DER", "-verify", "-CAfile", ca["cert"], "-noout",
    )
    check(verify.returncode == 0, "OpenSSL could not verify the CRL with the direct P-256 issuer",
          (verify.stdout + verify.stderr).decode("ascii", "replace"))
    return der, number


def openssl_echo_with_sigalgs(
    openssl: str,
    addr: str,
    ca_cert: Path,
    suite: str,
    hrr: bool,
    expected_cert: Path,
    scheme: str,
    log: Path,
    sigalgs: str,
) -> None:
    args = server_peer.openssl_client_args(openssl, addr, ca_cert, suite, hrr) + ("-sigalgs", sigalgs)
    with pq.process(log, *args, interactive=True) as peer:
        check(peer.stdin is not None, "OpenSSL client stdin was unavailable")
        peer.stdin.write(SERVER_ECHO)
        peer.stdin.flush()
        pq.until(peer, log, SERVER_ECHO)
        peer.stdin.close()
        check(peer.wait(timeout=15) == 0,
              "OpenSSL did not finish its verified issuer echo", log.read_text(errors="replace"))
    server_peer.check_open_ssl_session(log.read_bytes(), expected_cert, scheme, suite, hrr, SERVER_ECHO)


def server_matrix(
    server: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
    clean_crl: tuple[Path, int],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key, leaf = identity["key_server"], identity["server"]
        assert isinstance(key, dict) and isinstance(leaf, dict)
        for hrr in (False, True):
            log = work / f"server-{scheme}-{hrr}.log"
            client_log = work / f"server-{scheme}-{hrr}.openssl.log"
            crl = clean_crl if scheme == "mldsa65" and not hrr else None
            with server_peer.server_process(
                server, scheme, "stable", ca["der"], leaf["der"], key["encoded"], log, crl=crl,
            ) as (proc, addr):
                openssl_echo_with_sigalgs(
                    openssl, addr, ca["cert"], SUITE, hrr, leaf["der"], scheme, client_log,
                    SERVER_SIGALGS,
                )
                listener = server_peer.server_result(
                    proc, log, (server_peer.pass_line(scheme, hrr, "A", len(SERVER_ECHO)),),
                )
                check(listener.startswith("LISTENING 127.0.0.1:"), "server listener was not loopback")
            print(f"PASS direct P-256 issuer, ML-DSA server {scheme}, {'HRR' if hrr else 'direct'}")
            passed += 1
    return passed


def check_client_trace(
    raw: bytes,
    scheme: str,
    expected_leaf: Path,
    expected_server_leaf: Path,
    hrr: bool,
    *,
    issuer_id: int = 0x0403,
) -> None:
    cert_messages = client_peer.handshake_blocks(raw, b"<<<", b"Certificate")
    proof_messages = client_peer.handshake_blocks(raw, b"<<<", b"CertificateVerify")
    check(len(cert_messages) == 1 and len(proof_messages) == 1,
          "OpenSSL did not capture exactly one client Certificate and CertificateVerify")
    certs = client_peer.certificate_from_tls13_body(
        client_peer.handshake_body(cert_messages[0], 11),
    )
    check(len(certs) == 1 and certs[0] == expected_leaf.read_bytes(),
          "OpenSSL received a different client leaf or more than one certificate")
    server_cert_messages = client_peer.handshake_blocks(raw, b">>>", b"Certificate")
    check(len(server_cert_messages) == 1,
          "OpenSSL did not send exactly one independent ML-DSA server Certificate")
    server_certs = client_peer.certificate_from_tls13_body(
        client_peer.handshake_body(server_cert_messages[0], 11),
    )
    check(len(server_certs) == 1 and server_certs[0] == expected_server_leaf.read_bytes(),
          "OpenSSL sent a different peer server leaf or more than one certificate")
    proof_body = client_peer.handshake_body(proof_messages[0], 15)
    check(len(proof_body) >= 4, "client CertificateVerify body was truncated")
    proof_id = int.from_bytes(proof_body[:2], "big")
    proof_length = int.from_bytes(proof_body[2:4], "big")
    check(proof_id == SCHEME_IDS[scheme] and proof_length > 0 and len(proof_body) == 4 + proof_length,
          "OpenSSL saw a different ML-DSA client proof")

    requests = client_peer.handshake_blocks(raw, b">>>", b"CertificateRequest")
    check(len(requests) == 1, "OpenSSL did not emit exactly one CertificateRequest")
    extensions = client_peer.parse_extension_list(client_peer.handshake_body(requests[0], 13))
    check(13 in extensions, "CertificateRequest omitted signature_algorithms")
    proof_algorithms = client_peer.parse_signature_scheme_list(extensions[13])
    cert_algorithms = client_peer.parse_signature_scheme_list(extensions.get(50, extensions[13]))
    check(SCHEME_IDS[scheme] in proof_algorithms and 0x0905 in proof_algorithms,
          "CertificateRequest did not include the client and independent peer ML-DSA proofs",
          repr(proof_algorithms))
    check(issuer_id in cert_algorithms and 0x0807 not in cert_algorithms,
          "CertificateRequest did not offer the expected issuer without Ed25519",
          repr(cert_algorithms))
    client_peer.check_server_certificate_verify(raw, 0x0905)
    client_hellos = len(client_peer.handshake_blocks(raw, b"<<<", b"ClientHello"))
    server_hello_messages = client_peer.handshake_blocks(raw, b">>>", b"ServerHello")
    server_hellos = len(server_hello_messages)
    expected_count = 2 if hrr else 1
    check(client_hellos == expected_count and server_hellos == expected_count,
          "OpenSSL trace did not prove the requested direct/HRR client flight",
          f"ClientHello={client_hellos}, ServerHello={server_hellos}")
    body = client_peer.handshake_body(server_hello_messages[-1], 2)
    check(len(body) >= 38, "final ServerHello was truncated")
    pos = 34
    session_id_length = body[pos]
    pos += 1
    check(pos + session_id_length + 5 <= len(body), "ServerHello session or cipher was truncated")
    pos += session_id_length
    cipher = int.from_bytes(body[pos:pos + 2], "big")
    pos += 3  # cipher suite and legacy compression method
    extensions = client_peer.parse_extension_vector(body[pos:])
    key_share = extensions.get(51, b"")
    check(cipher == 0x1301 and extensions.get(43) == b"\x03\x04",
          "OpenSSL client session did not negotiate TLS 1.3 and the configured cipher suite",
          f"cipher=0x{cipher:04x}, supported_versions={extensions.get(43)!r}")
    check(len(key_share) >= 4 and int.from_bytes(key_share[:2], "big") == 0x11EC and
          int.from_bytes(key_share[2:4], "big") == len(key_share) - 4,
          "OpenSSL client session did not negotiate the exact hybrid group",
          f"key_share={key_share[:4].hex()} length={len(key_share)}")
    check(b"ALPN protocols advertised by the client: irc" in raw and
          b"ALPN protocols selected: irc" in raw,
          "OpenSSL server did not confirm negotiated ALPN irc")
    check(any(content_type == b"\x17" for _, content_type in client_peer.inner_content_blocks(raw, b"<<<")),
          "OpenSSL trace omitted the client's nonempty TLS application-data request")


def client_case(
    client: Path,
    openssl: str,
    work: Path,
    p256_ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
    peer_identity: tuple[Path, Path],
    peer_leaf_der: Path,
    peer_root_der: Path,
    scheme: str,
    hrr: bool,
) -> None:
    identity = identities[scheme]
    key, leaf = identity["key_client"], identity["client"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    log = work / f"client-{scheme}-{hrr}.openssl.log"
    addr = pq.address()
    with pq.process(
        log,
        *client_peer.openssl_server_args(
            openssl, addr, peer_identity, p256_ca["cert"], SUITE,
            request_client=True, client_sigalgs=CLIENT_SIGALGS,
        ),
    ) as peer:
        pq.until(peer, log, b"ACCEPT")
        client_peer.client_result(
            client, scheme, addr, 0 if hrr else 1, peer_root_der, p256_ca["der"],
            leaf["der"], key["encoded"], success=True,
        )
        try:
            status = peer.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL did not finish the verified P-256 client echo") from exc
        check(status == 0, "OpenSSL did not accept the ML-DSA client echo",
              log.read_text(encoding="ascii", errors="replace"))
    check_client_trace(log.read_bytes(), scheme, leaf["der"], peer_leaf_der, hrr)
    print(f"PASS direct P-256 issuer, ML-DSA client {scheme}, {'HRR' if hrr else 'direct'}")


def server_negative(
    server: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
    *,
    label: str,
    sigalgs: str,
    expected: str,
    check_issuer_missing: bool,
) -> None:
    key, leaf = identity["key_server"], identity["server"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"server-negative-{label}.log"
    client_log = work / f"server-negative-{label}.openssl.log"
    with server_peer.server_process(
        server, "mldsa65", "stable", ca["der"], leaf["der"], key["encoded"], server_log,
    ) as (proc, addr):
        args = server_peer.openssl_client_args(openssl, addr, ca["cert"], SUITE, False) + (
            "-sigalgs", sigalgs,
        )
        with pq.process(client_log, *args) as peer:
            try:
                status = peer.wait(timeout=15)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"OpenSSL {label} refusal did not finish") from exc
            check(status != 0, f"OpenSSL {label} peer unexpectedly completed successfully",
                  client_log.read_text(errors="replace"))
        server_peer.server_result(proc, server_log, (f"armor_mldsa_server: {expected}",), 1)
    trace = client_log.read_bytes()
    client_hellos = client_peer.handshake_blocks(trace, b">>>", b"ClientHello")
    check(len(client_hellos) == 1, f"OpenSSL did not send exactly one {label} ClientHello")
    extensions = client_peer.parse_client_hello_extensions(
        client_peer.handshake_body(client_hellos[0], 1),
    )
    check(13 in extensions, f"OpenSSL {label} ClientHello omitted signature_algorithms")
    proof_algorithms = client_peer.parse_signature_scheme_list(extensions[13])
    cert_algorithms = client_peer.parse_signature_scheme_list(extensions.get(50, extensions[13]))
    if check_issuer_missing:
        check(0x0904 in proof_algorithms and 0x0905 in proof_algorithms and 0x0906 in proof_algorithms and
              0x0403 not in cert_algorithms,
              "issuer-only omission did not retain all ML-DSA proofs and omit ECDSA issuer support",
              f"proof={proof_algorithms}, cert={cert_algorithms}")
    else:
        check(0x0904 in proof_algorithms and 0x0906 in proof_algorithms and 0x0905 not in proof_algorithms and
              0x0403 in cert_algorithms,
              "proof-only omission did not preserve other ML-DSA and ECDSA issuer offers",
              f"proof={proof_algorithms}, cert={cert_algorithms}")
    check(not client_peer.handshake_blocks(trace, b"<<<", b"Certificate") and
          not client_peer.handshake_blocks(trace, b"<<<", b"CertificateVerify"),
          f"server {label} refusal emitted certificate or proof evidence")
    check(SERVER_ECHO not in trace, f"server {label} refusal reached application data")


def client_no_identity_evidence(raw: bytes, label: str) -> None:
    client_peer.check_no_client_identity_flight(raw, label)
    check(not client_peer.handshake_blocks(raw, b"<<<", b"CertificateVerify"),
          f"client {label} refusal emitted CertificateVerify proof evidence")
    check(CLIENT_ECHO not in raw and client_peer.REVERSED_ECHO not in raw,
          f"client {label} refusal reached application data")


def client_negative(
    client: Path,
    openssl: str,
    work: Path,
    p256_ca: dict[str, Path],
    identity: dict[str, object],
    peer_identity: tuple[Path, Path],
    peer_root_der: Path,
    *,
    label: str,
    client_sigalgs: str,
    expected: str,
    check_issuer_missing: bool,
) -> None:
    key, leaf = identity["key_client"], identity["client"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"client-negative-{label}.openssl.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *client_peer.openssl_server_args(
            openssl, addr, peer_identity, p256_ca["cert"], SUITE,
            request_client=True, client_sigalgs=client_sigalgs,
        ),
    ) as peer:
        pq.until(peer, server_log, b"ACCEPT")
        client_peer.client_result(
            client, "mldsa65", addr, 1, peer_root_der, p256_ca["der"], leaf["der"],
            key["encoded"], success=False, expected_error=expected,
        )
        try:
            peer.wait(timeout=15)
        except subprocess.TimeoutExpired:
            peer.terminate()
            peer.wait(timeout=3)
    raw = server_log.read_bytes()
    requests = client_peer.handshake_blocks(raw, b">>>", b"CertificateRequest")
    check(len(requests) == 1, f"OpenSSL did not emit the {label} CertificateRequest")
    extensions = client_peer.parse_extension_list(client_peer.handshake_body(requests[0], 13))
    check(13 in extensions, f"{label} CertificateRequest omitted signature_algorithms")
    proof_algorithms = client_peer.parse_signature_scheme_list(extensions[13])
    cert_algorithms = client_peer.parse_signature_scheme_list(extensions.get(50, extensions[13]))
    if check_issuer_missing:
        check(0x0905 in proof_algorithms and 0x0807 in cert_algorithms and 0x0403 not in cert_algorithms,
              "issuer-only omission did not retain ML-DSA proof and Ed25519 offers",
              f"proof={proof_algorithms}, cert={cert_algorithms}")
    else:
        check(0x0904 in proof_algorithms and 0x0906 in proof_algorithms and 0x0905 not in proof_algorithms and
              0x0403 in cert_algorithms,
              "proof-only omission did not preserve other ML-DSA and ECDSA issuer offers",
              f"proof={proof_algorithms}, cert={cert_algorithms}")
    client_peer.check_server_certificate_verify(raw, 0x0905)
    client_no_identity_evidence(raw, label)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="Armor ML-DSA server executable")
    parser.add_argument("--client", required=True, type=Path, help="Armor ML-DSA client executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    server, client = args.server.resolve(), args.client.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        openssl_version = version_checks(openssl, server, client)
        print(openssl_version)
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-issuer-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            ca = p256_ca(openssl, work)
            identities = make_direct_identities(openssl, work, ca)
            configure_p256_crl_counter(openssl, ca, FIRST_CRL_NUMBER)
            clean_crl = generate_p256_crl(
                openssl, ca, work, "clean-boundary", FIRST_CRL_NUMBER, has_revocations=False,
            )

            peer_ca = pq.authority(openssl, work, "ML-DSA-65")
            peer_identity = pq.leaf(openssl, work, "ML-DSA-65", peer_ca)
            mldsa.command(openssl, "verify", "-CAfile", peer_ca[0], "-purpose", "sslserver", peer_identity[0])
            peer_leaf_der = work / "independent-mldsa65-server-leaf.der"
            mldsa.command(openssl, "x509", "-in", peer_identity[0], "-outform", "DER", "-out", peer_leaf_der)
            peer_root_der = work / "independent-mldsa65-server-root.der"
            mldsa.command(openssl, "x509", "-in", peer_ca[0], "-outform", "DER", "-out", peer_root_der)

            server_passes = server_matrix(server, openssl, work, ca, identities, clean_crl)
            client_passes = 0
            for scheme in SCHEMES:
                for hrr in (False, True):
                    client_case(
                        client, openssl, work, ca, identities, peer_identity, peer_leaf_der,
                        peer_root_der, scheme, hrr,
                    )
                    client_passes += 1

            server_negative(
                server, openssl, work, ca, identities["mldsa65"],
                label="issuer-omitted", sigalgs="mldsa44:mldsa65:mldsa87",
                expected="NoCompatibleCertificate", check_issuer_missing=True,
            )
            server_negative(
                server, openssl, work, ca, identities["mldsa65"],
                label="proof-omitted", sigalgs="mldsa44:mldsa87:ecdsa_secp256r1_sha256",
                expected="NoCommonSignatureAlgorithms", check_issuer_missing=False,
            )
            print("PASS ML-DSA server issuer/proof negatives returned typed refusals without server proof")

            p256_identity = identities["mldsa65"]
            client_negative(
                client, openssl, work, ca, p256_identity, peer_identity, peer_root_der,
                label="issuer-omitted", client_sigalgs="mldsa44:mldsa65:mldsa87:ed25519",
                expected="UnsupportedSignatureScheme", check_issuer_missing=True,
            )
            client_negative(
                client, openssl, work, ca, p256_identity, peer_identity, peer_root_der,
                label="proof-omitted",
                client_sigalgs="mldsa44:mldsa87:ecdsa_secp256r1_sha256",
                expected="UnsupportedSignatureScheme", check_issuer_missing=False,
            )
            print("PASS ML-DSA client issuer/proof negatives returned typed refusals without client proof")

            server_leaf = identities["mldsa65"]["server"]
            assert isinstance(server_leaf, dict)
            crl_peer.revoke_leaf(openssl, ca, server_leaf)
            updated_crl = generate_p256_crl(
                openssl, ca, work, "revoked-successor", FIRST_CRL_NUMBER + 1, has_revocations=True,
            )
            revoked_key = identities["mldsa65"]["key_server"]
            assert isinstance(revoked_key, dict)
            crl_peer.server_failure(
                server, "mldsa65", ca["der"], server_leaf["der"], revoked_key,
                label="direct P-256 revoked server leaf", expected="WithdrawnCredential",
                crl=updated_crl,
            )
            crl_peer.server_failure(
                server, "mldsa65", ca["der"], server_leaf["der"], revoked_key,
                label="direct P-256 stale CRL floor", expected="CrlNumberTooLow",
                crl=(clean_crl[0], updated_crl[1]),
            )

        check(server_passes == 6 and client_passes == 6,
              "issuer interop positive matrix pass-count mismatch")
        print(
            "PASS Armor ML-DSA direct P-256 issuer acceptance: 6 server + 6 client TLS 1.3 "
            "hybrid/irc echoes (3 schemes x direct/HRR), 4 typed issuer/proof refusals with no "
            "rejected-side proof, and 2 server CRL refusals at consecutive 20-octet CRLNumber "
            "values 2**159 - 2 and 2**159 - 1"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA issuer interop: {exc}")
