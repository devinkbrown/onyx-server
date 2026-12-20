#!/usr/bin/env python3
"""Exercise direct ML-DSA issuers and issuer-signed CRLs in both Armor TLS roles.

The experimental peers get only their own leaf seeds over stdin. A separate
OpenSSL server authenticates each client. The regular Armor client observes the
proof and issuer schemes separately. All material is disposable and local.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import armor_mixed_crl_interop as dual
import armor_mixed_interop as mixed
import armor_mldsa_client_interop as client
import armor_mldsa_crl_interop as revocation
import armor_mldsa_issuer_interop as direct
import armor_mldsa_server_interop as server
import armor_mldsa_sign_interop as pki
import armor_mldsa_state_interop as state
import armor_pq_authority as authority
import armor_pq_interop as pq

SCHEMES = direct.SCHEMES
SCHEME_IDS = direct.SCHEME_IDS
OFFER = ":".join(SCHEMES)
check = pq.check


def request_offers(raw: bytes, offered: str) -> None:
    requests = client.handshake_blocks(raw, b">>>", b"CertificateRequest")
    check(len(requests) == 1, "expected exactly one CertificateRequest")
    extensions = client.parse_extension_list(client.handshake_body(requests[0], 13))
    check(13 in extensions, "CertificateRequest lacked signature_algorithms")
    expected = tuple(SCHEME_IDS[name] for name in offered.split(":"))
    proofs = client.parse_signature_scheme_list(extensions[13])
    certs = client.parse_signature_scheme_list(extensions.get(50, extensions[13]))
    check(proofs == expected and certs == expected, "unexpected CertificateRequest algorithms",
          repr((expected, proofs, certs)))


def server_handshake(args, work, identity, issuer, crl, retry, *, strict=False, omit=None):
    log = work / "server.log"
    scheme = identity.scheme
    with server.server_process(
        args.server, scheme, "stable", identity.ca["der"], identity.leaf, identity.key, log, crl=crl,
    ) as (process, address):
        if omit:
            offered = ":".join(name for name in SCHEMES if name != omit)
            peer_log = work / "refused-server.log"
            argv = server.openssl_client_args(args.openssl, address, identity.ca["cert"], direct.SUITE, False)
            with pq.process(peer_log, *argv, "-sigalgs", offered) as peer:
                check(peer.wait(timeout=15) != 0, "incompatible server credentials were accepted")
            expected = "NoCompatibleCertificate" if omit == issuer else "NoCommonSignatureAlgorithms"
            server.server_result(process, log, (f"armor_mldsa_server: {expected}",), 1)
            raw = peer_log.read_bytes()
            mixed.check_offers(raw, offered, False)
            for message in (b"Certificate", b"CertificateVerify"):
                check(not client.handshake_blocks(raw, b"<<<", message), "server sent a refused identity")
            return
        if strict:
            session = pq.run_json(*server.armor_client_args(
                args.armor, address, identity.ca["cert"], hrr=retry, strict_issuers=True,
            ))
            suite = session.get("cipher", {}).get("name")
            check(suite in server.SUITES, "unexpected Armor cipher")
            pq.check_session_json(session, scheme, suite, server.GROUP, server.GROUP_ID,
                                  alpn="irc", ech_accepted=None, hello_retry_request=retry)
            check(session["certificate"].get("issuer_signature_ids") == [SCHEME_IDS[issuer]],
                  "strict Armor client reported the wrong direct issuer")
            result = server.pass_line(scheme, retry, "A", 0)
        else:
            result = mixed.echo(args.openssl, work, address, identity, OFFER, retry, direct.SUITE)
        server.server_result(process, log, (result,))


def client_handshake(args, work, identity, issuer, crl, peer_material, retry, *, omit=None):
    peer_identity, peer_leaf, peer_root = peer_material
    offered = ":".join(name for name in SCHEMES if name != omit)
    log = work / "client.log"
    address = pq.address()
    with pq.process(
        log, *client.openssl_server_args(
            args.openssl, address, peer_identity, identity.ca["cert"], direct.SUITE,
            request_client=True, client_sigalgs=offered,
        ),
    ) as peer:
        pq.until(peer, log, b"ACCEPT")
        client.client_result(
            args.client, identity.scheme, address, 0 if retry else 1, peer_root, identity.ca["der"],
            identity.leaf, identity.key, crl=crl, success=omit is None,
            expected_error="UnsupportedSignatureScheme" if omit else None,
        )
        status = peer.wait(timeout=15)
    raw = log.read_bytes()
    request_offers(raw, offered)
    if omit:
        client.check_server_certificate_verify(raw, 0x0905)
        direct.client_no_identity_evidence(raw, "unavailable client proof or issuer")
        return
    check(status == 0, "OpenSSL did not accept client authentication")
    direct.check_client_trace(raw, identity.scheme, identity.leaf, peer_leaf, retry,
                              issuer_id=SCHEME_IDS[issuer])


def credentials(args, work, ca, scheme, role, label):
    pair = authority.issue_identity(args.openssl, work, ca, scheme, role, label)
    return mixed.Identity(scheme, ca, pair["leaf"]["der"], pair["key"]["encoded"]), pair


def verify_usage(args, work, ca, scheme, pairs, peer_root):
    """Keep the issuing key, subject and proof fixed while changing KeyUsage."""
    ext = work / "incompatible-ca.cnf"
    ext.write_text(
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign,keyAgreement\n"
        "subjectKeyIdentifier=hash\n", encoding="ascii",
    )
    bad_ca = work / "incompatible-ca.der"
    pki.command(
        args.openssl, "x509", "-in", ca["cert"], "-signkey", ca["key"], "-clrext",
        "-extfile", ext, "-outform", "DER", "-out", bad_ca,
    )
    for role, pair in pairs.items():
        bad_leaf = pki.issue_leaf(
            args.openssl, work, ca, pair["key"], f"incompatible-{role}", role,
            key_usage="critical,digitalSignature,keyEncipherment",
        )
        for root, leaf, error in (
            (ca["der"], bad_leaf, "InvalidLeafCertificate"),
            (bad_ca, pair["leaf"], "InvalidTrustAnchor"),
        ):
            if role == "server":
                revocation.server_failure(
                    args.server, scheme, root, leaf["der"], pair["key"],
                    label="server " + error, expected=error, crl=None,
                )
            else:
                revocation.client_preconnect_failure(
                    args.client, scheme, peer_root, root, leaf, pair["key"],
                    label="client " + error, expected=error, crl=None,
                )


def verify_revocation(args, work, ca, scheme, clean, pairs, peer_material):
    peer_identity, _, peer_root = peer_material
    for role in ("server", "client"):
        revocation.revoke_leaf(args.openssl, ca, pairs[role]["leaf"])
    updated = authority.signed_crl(args.openssl, work, ca, "withdrawn")
    check(updated[1] == clean[1] + 1, "unexpected issuer sequence")
    damaged = work / "damaged.der"
    raw = updated[0].read_bytes()
    damaged.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    for source, error in (
        ((damaged, updated[1]), "BadSignature"),
        ((clean[0], updated[1]), "CrlNumberTooLow"),
        (updated, "WithdrawnCredential"),
    ):
        revocation.server_failure(
            args.server, scheme, ca["der"], pairs["server"]["leaf"]["der"], pairs["server"]["key"],
            label="server " + error, expected=error, crl=source,
        )
        revocation.client_preconnect_failure(
            args.client, scheme, peer_root, ca["der"], pairs["client"]["leaf"], pairs["client"]["key"],
            label="client " + error, expected=error, crl=source,
        )

    both = {f"key_{role}_a": pair["key"] for role, pair in pairs.items()}
    both.update({f"{role}_a": pair["leaf"] for role, pair in pairs.items()})
    revocation.server_revoke_refresh_case(
        args.server, args.openssl, work, ca, scheme, both, clean, updated,
    )
    revocation.hrr_client_refusal(
        args.client, args.openssl, work, ca, peer_identity, peer_root, scheme, both, clean, updated,
    )


def run_issuer(args, work, issuer, peer_material):
    work.mkdir(mode=0o700)
    ca = authority.create_ca(args.openssl, work, issuer, "issuer")
    issued = {}
    for scheme in SCHEMES:
        issued[scheme] = {
            role: credentials(args, work, ca, scheme, role, f"{role}-{scheme}")
            for role in ("server", "client")
        }
    clean = authority.signed_crl(args.openssl, work, ca, "clean")
    for scheme, roles in issued.items():
        server_identity = roles["server"][0]
        client_identity = roles["client"][0]
        for retry in (False, True):
            server_handshake(args, work, server_identity, issuer, clean, retry)
            server_handshake(args, work, server_identity, issuer, clean, retry, strict=True)
            client_handshake(args, work, client_identity, issuer, clean, peer_material, retry)
        if scheme != issuer:
            for omit in (scheme, issuer):
                server_handshake(args, work, server_identity, issuer, clean, False, omit=omit)
                client_handshake(args, work, client_identity, issuer, clean, peer_material, False, omit=omit)
        print(f"PASS issuer={issuer} proof={scheme} both roles, direct and retry, strict Armor verification")

    # An issuer and its leaf use different parameter sets in every revocation case.
    scheme = SCHEMES[(SCHEMES.index(issuer) + 1) % len(SCHEMES)]
    pairs = {role: pair for role, (_, pair) in issued[scheme].items()}
    verify_usage(args, work, ca, scheme, pairs, peer_material[2])
    verify_revocation(args, work, ca, scheme, clean, pairs, peer_material)
    print(f"PASS issuer={issuer} signed CRL, stale and damaged list refusals, withdrawal before proof")


def mixed_issuers(args, work):
    """Choose between two different ML-DSA issuers on the same listener."""
    work.mkdir(mode=0o700)
    pq_ca = authority.create_ca(args.openssl, work, "mldsa44", "pq-issuer")
    ed_ca = authority.create_ca(args.openssl, work, "mldsa87", "ed-issuer")
    primary, _ = credentials(args, work, pq_ca, "mldsa65", "server", "primary")
    classical = mixed.identity(args.openssl, work, ed_ca, "ed25519", "classical")
    shared = mixed.identity(args.openssl, work, pq_ca, "ed25519", "shared")
    pq_list = authority.signed_crl(args.openssl, work, pq_ca, "pq-list")
    ed_list = authority.signed_crl(args.openssl, work, ed_ca, "ed-list")
    pq_state, ed_state = work / "pq-state", work / "ed-state"
    for path in (pq_state, ed_state):
        dual.make_state_dir(path)
    both = "ed25519:mldsa65:mldsa44:mldsa87"
    # Keep both endpoint proof algorithms in the offer while removing just
    # the preferred issuer. The peer trusts only the expected alternative.
    for policy, preferred, fallback, restricted in (
        ("prefer-pq", primary, classical, "ed25519:mldsa65:mldsa87"),
        ("prefer-ed", classical, primary, "ed25519:mldsa65:mldsa44"),
    ):
        with dual.mixed_server(
            args.server, work, primary, classical, policy, 4, "stable", pq_list, ed_list,
            pq_state, ed_state, bootstrap=policy == "prefer-pq",
        ) as (process, address, log):
            results = []
            for retry in (False, True):
                for selected, offer in ((preferred, both), (fallback, restricted)):
                    results.append(mixed.echo(args.openssl, work, address, selected, offer, retry, direct.SUITE))
            server.server_result(process, log, tuple(results))
    before = [dual.state_record(path).read_bytes() for path in (pq_state, ed_state)]
    dual.expected_startup_failure(
        args.server, work, primary, shared, "prefer-pq", pq_list, pq_list, pq_state, ed_state,
        "MixedIssuerConflict",
    )
    check([dual.state_record(path).read_bytes() for path in (pq_state, ed_state)] == before,
          "duplicate issuer changed independent histories")
    print("PASS mixed ML-DSA issuers, 8 echoes and duplicate issuer refusal")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--server", "--client", "--armor"):
        parser.add_argument(option, type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    args.server = args.server.resolve()
    args.client = args.client.resolve()
    args.armor = args.armor.resolve()
    if "/" in args.openssl:
        args.openssl = str(Path(args.openssl).resolve())
    check(args.armor.is_file() and os.access(args.armor, os.X_OK), "Armor executable is unavailable")
    old_umask = os.umask(0o077)
    try:
        print(direct.version_checks(args.openssl, args.server, args.client))
        with tempfile.TemporaryDirectory(prefix="armor-pq-issuer-", dir=server.cache_directory()) as temporary:
            work = Path(temporary)
            peer_identity, peer_root = state.peer_server(args.openssl, work)
            peer_leaf = work / "peer.der"
            pki.command(args.openssl, "x509", "-in", peer_identity[0], "-outform", "DER", "-out", peer_leaf)
            for issuer in SCHEMES:
                run_issuer(args, work / issuer, issuer, (peer_identity, peer_leaf, peer_root))
            mixed_issuers(args, work / "mixed")
            print("PASS 18 OpenSSL server echoes, 18 client echoes, 18 strict Armor verifications, "
                  "24 independent scheme refusals, 12 KeyUsage refusals and 24 revocation checks")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA issuer interoperability: {exc}")
