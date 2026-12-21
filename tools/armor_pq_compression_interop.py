#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test Armor TLS certificate compression against an independent OpenSSL peer.

    python3 -B tools/armor_pq_compression_interop.py /path/to/armor \
        [--openssl openssl]

OpenSSL must support ML-DSA, X25519MLKEM768, and TLS 1.3 certificate
compression. All connections are loopback-only. The temporary private PKI is
created under this repository's .zig-cache with a restrictive umask and is
removed when the harness exits.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from armor_pq_interop import (
    GROUP,
    SCHEMES,
    SIGNATURE_IDS,
    SUITES,
    address,
    authority,
    check,
    check_session_json,
    process,
    run,
    run_json,
    until,
)
from armor_flight_measure import trial


ROOT = Path(__file__).resolve().parents[1]
INTERMEDIATE_SIGNATURE_ID = SIGNATURE_IDS["mldsa44"]
ROOT_SIGNATURE_ID = SIGNATURE_IDS["mldsa65"]
SAN_NAMES = (
    "localhost",
    *(f"s{index:02d}.armor.test" for index in range(32)),
)


def intermediate(ssl, work, root):
    cert = work / "ML-DSA-44.intermediate.pem"
    key = work / "ML-DSA-44.intermediate.key"
    csr = work / "ML-DSA-44.intermediate.csr"
    extensions = work / "ML-DSA-44.intermediate.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\n",
        encoding="ascii",
    )
    run(ssl, "genpkey", "-algorithm", "ML-DSA-44", "-out", key)
    run(ssl, "req", "-new", "-key", key, "-out", csr, "-subj", "/CN=Armor ML-DSA-44 intermediate CA")
    run(
        ssl,
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        root[0],
        "-CAkey",
        root[1],
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions,
        "-out",
        cert,
    )
    return cert, key


def compression_leaf(ssl, work, alg, issuer):
    cert = work / f"{alg}.leaf.pem"
    key = work / f"{alg}.leaf.key"
    csr = work / f"{alg}.leaf.csr"
    extensions = work / f"{alg}.leaf.ext"
    sans = ",".join(f"DNS:{name}" for name in SAN_NAMES)
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={sans}\n",
        encoding="ascii",
    )
    run(ssl, "genpkey", "-algorithm", alg, "-out", key)
    run(ssl, "req", "-new", "-key", key, "-out", csr, "-subj", "/CN=localhost")
    run(
        ssl,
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
        cert,
    )
    return cert, key


def server_args(ssl, address_text, identity, issuing_ca, suite, *extra):
    return (
        ssl,
        "s_server",
        "-accept",
        address_text,
        "-cert",
        identity[0],
        "-key",
        identity[1],
        "-cert_chain",
        issuing_ca[0],
        "-tls1_3",
        "-groups",
        GROUP,
        "-alpn",
        "irc",
        "-ciphersuites",
        suite,
        "-www",
        *extra,
    )


def client_args(
    armor,
    address_text,
    root,
    initial_shares,
    compression,
    server_name="localhost",
    require_mldsa=True,
):
    args = [armor, "s_client"]
    if address_text is not None:
        args.extend(("-connect", address_text))
    args.extend([
        "-CAfile",
        root,
        "-servername",
        server_name,
        "-groups",
        GROUP,
        "-initial-shares",
        str(initial_shares),
        "-require-mldsa-issuers",
        "-alpn",
        "irc",
        "-json",
    ])
    if require_mldsa:
        args.insert(args.index("-require-mldsa-issuers"), "-require-mldsa")
    if compression:
        args.append("-cert-compression")
    return tuple(args)


def check_path(certificate, expected_indices, expected_anchor):
    entries = certificate.get("path_entry_indices")
    anchor = certificate.get("trust_anchor_index")
    check(type(entries) is list and all(type(i) is int for i in entries) and
          entries == expected_indices and type(anchor) is int and anchor == expected_anchor,
          "wrong selected certificate path or trust anchor")


def test_selected_path(armor, ssl, work, root, issuing_ca, identity, unrelated):
    """Count all wire entries. Select the first usable copy at index 3."""
    chain = work / "extras.pem"
    chain.write_bytes(b"".join(cert.read_bytes() for cert in (
        unrelated, unrelated, issuing_ca[0], issuing_ca[0], root[0],
    )))
    address_text = address()
    log = work / "openssl-extra-certificates.log"
    suite = SUITES[0]
    with process(log, *server_args(ssl, address_text, identity, (chain,), suite, "-cert_comp")) as server:
        until(server, log, b"ACCEPT")
        for slot, roots in enumerate(((root[0], unrelated), (unrelated, root[0]))):
            bundle = work / f"roots-{slot}.pem"
            bundle.write_bytes(b"".join(cert.read_bytes() for cert in roots))
            for shares in (1, 0):
                for compressed in (False, True):
                    value = run_json(*client_args(
                        armor, address_text, bundle, shares, compressed, require_mldsa=False,
                    ))
                    check_session_json(value, "ed25519", suite, alpn="irc",
                                       hello_retry_request=shares == 0, presented_count=6)
                    cert = value["certificate"]
                    check_path(cert, [0, 3], slot)
                    check(cert.get("issuer_signature_ids") == [INTERMEDIATE_SIGNATURE_ID, ROOT_SIGNATURE_ID],
                          "issuer IDs include unused or duplicate entries")
                    check(value.get("certificate_compressed") is compressed,
                          "wrong compression result for reordered path")
        # A copy of the root in the server's chain cannot grant local trust.
        run_json(*client_args(armor, address_text, unrelated, 0, True, require_mldsa=False),
                 reject=True, expected=("verification", "trust"))


def assert_session(value, scheme, suite, compressed, hrr):
    check_session_json(
        value,
        scheme,
        suite,
        alpn="irc",
        hello_retry_request=hrr,
        presented_count=2,
    )
    certificate = value["certificate"]
    check_path(certificate, [0, 1], 0)
    check(
        certificate.get("issuer_signature_ids") == [INTERMEDIATE_SIGNATURE_ID, ROOT_SIGNATURE_ID],
        "wrong leaf-first issuer signature ids",
        repr(certificate),
    )
    check(
        value.get("certificate_compressed") is compressed,
        "unexpected certificate_compressed report",
        repr(value),
    )


def connect_success(
    armor,
    address_text,
    root,
    suite,
    scheme,
    initial_shares,
    compression,
    expected_compression=None,
    require_mldsa=True,
):
    report = run_json(
        *client_args(
            armor,
            address_text,
            root,
            initial_shares,
            compression,
            require_mldsa=require_mldsa,
        )
    )
    assert_session(
        report,
        scheme,
        suite,
        compression if expected_compression is None else expected_compression,
        initial_shares == 0,
    )
    return report


def test_matrix(armor, ssl, work, root, issuing_ca, identity, scheme, suite, wrong_root):
    address_text = address()
    log = work / f"openssl-{scheme}-{SUITES.index(suite)}.log"
    with process(log, *server_args(ssl, address_text, identity, issuing_ca, suite, "-cert_comp")) as server:
        until(server, log, b"ACCEPT")

        for initial_shares in (1, 0):
            for compression in (False, True):
                is_mldsa_leaf = scheme in SCHEMES
                log_bytes = log.read_bytes()
                precompression_failed = b"Error compressing certs on ctx" in log_bytes
                if not is_mldsa_leaf:
                    check(
                        not precompression_failed,
                        "OpenSSL failed to pre-compress the Ed25519 leaf chain",
                        log.read_text(errors="replace"),
                    )
                # OpenSSL 4.1.1 logs this error for ML-DSA provider-key slots
                # and sends a normal Certificate. Peers that pre-compress these
                # keys successfully must report the compressed form when offered.
                expected_compression = compression and not precompression_failed
                connect_success(
                    armor,
                    address_text,
                    root[0],
                    suite,
                    scheme,
                    initial_shares,
                    compression,
                    expected_compression=expected_compression,
                    require_mldsa=is_mldsa_leaf,
                )

        if scheme == "mldsa65" and suite == SUITES[0]:
            wrong_ca = run_json(
                *client_args(armor, address_text, wrong_root, 1, True),
                reject=True,
                expected=("verification", "trust"),
            )
            check(wrong_ca["class"] == "trust", "wrong CA did not fail as a trust error", repr(wrong_ca))
            wrong_name = run_json(
                *client_args(
                    armor,
                    address_text,
                    root[0],
                    1,
                    True,
                    "wrong.invalid",
                    require_mldsa=True,
                ),
                reject=True,
                expected=("verification", "identity"),
            )
            check(wrong_name["class"] == "identity", "wrong name did not fail as an identity error", repr(wrong_name))
        elif scheme == "ed25519" and suite == SUITES[0]:
            wrong_ca = run_json(
                *client_args(armor, address_text, wrong_root, 1, True, require_mldsa=False),
                reject=True,
                expected=("verification", "trust"),
            )
            check(wrong_ca["class"] == "trust", "compressed wrong CA did not fail as trust", repr(wrong_ca))
            wrong_name = run_json(
                *client_args(
                    armor,
                    address_text,
                    root[0],
                    1,
                    True,
                    "wrong.invalid",
                    require_mldsa=False,
                ),
                reject=True,
                expected=("verification", "identity"),
            )
            check(wrong_name["class"] == "identity", "compressed wrong name did not fail as identity", repr(wrong_name))


def test_peer_disabled_fallback(armor, ssl, work, root, issuing_ca, identity, scheme):
    address_text = address()
    log = work / "openssl-disabled-compression.log"
    with process(
        log,
        *server_args(ssl, address_text, identity, issuing_ca, SUITES[0], "-cert_comp", "-no_tx_cert_comp"),
    ) as server:
        until(server, log, b"ACCEPT")
        value = connect_success(
            armor,
            address_text,
            root[0],
            SUITES[0],
            scheme,
            1,
            True,
            expected_compression=False,
            require_mldsa=False,
        )
        check(value.get("certificate_compressed") is False, "server disabled transmission but sent compressed certificate", repr(value))


def measure_local(armor, ssl, work, root, issuing_ca, identities):
    suite = SUITES[0]
    profiles = ((0, None), (40, None), (40, 125000))
    for scheme in ("ed25519", "mldsa65"):
        address_text = address()
        log = work / f"measure-{scheme}.log"
        with process(log, *server_args(ssl, address_text, identities[scheme], issuing_ca, suite, "-cert_comp")) as server:
            until(server, log, b"ACCEPT")
            precompression_failed = b"Error compressing certs on ctx" in log.read_bytes()
            if scheme == "ed25519":
                check(not precompression_failed, "Ed25519 compression control did not pre-compress")
            for offered in (False, True):
                compressed = offered and not precompression_failed
                cmd = client_args(armor, None, root[0], 1, offered, require_mldsa=scheme == "mldsa65")
                for delay_ms, rate_bytes_s in profiles:
                    measured = []
                    for index in range(6):  # one warmup, then five measured cold CLI runs
                        session, row = trial(cmd, address_text, delay_ms, rate_bytes_s, flight_cap=65536)
                        assert_session(session, scheme, suite, compressed, False)
                        client_bytes, server_bytes = row["hello_wire_bytes"], row["server_first_wire_bytes"]
                        check(0 < client_bytes <= 65536 and 0 < server_bytes <= 65536, "invalid measured flight size")
                        serialization_ns = 0 if rate_bytes_s is None else sum(
                            (size * 1_000_000_000 + rate_bytes_s - 1) // rate_bytes_s
                            for size in (client_bytes, server_bytes)
                        )
                        minimum_ns = 2 * delay_ms * 1_000_000 + serialization_ns
                        check(row["cli_elapsed_us"] * 1000 + 999 >= minimum_ns, "trial beat its flight pacing budget")
                        if index:
                            measured.append(row)
                    sizes = {(item["hello_wire_bytes"], item["server_first_wire_bytes"]) for item in measured}
                    check(len(sizes) == 1, "first-flight sizes varied across measured trials", repr(sizes))
                    client_bytes, server_bytes = sizes.pop()
                    elapsed = sorted(item["cli_elapsed_us"] for item in measured)
                    p50_us = elapsed[(len(elapsed) + 1) // 2 - 1]
                    rate = "unlimited" if rate_bytes_s is None else f"{rate_bytes_s}Bps"
                    print(
                        f"MEASURE case={scheme}/{'zlib-offered' if offered else 'raw'} "
                        f"compressed={str(compressed).lower()} delay={delay_ms}ms rate={rate} "
                        f"client_first_bytes={client_bytes} server_first_bytes={server_bytes} "
                        f"cold_cli_launch_to_verified_exit_nearest_rank_p50_ms={p50_us / 1000:.3f} "
                        f"max_ms={elapsed[-1] / 1000:.3f} n=5"
                    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--measure", action="store_true", help="repeat four loopback compression cases under fixed flight profiles")
    args = parser.parse_args()
    armor, ssl = args.armor.resolve(), args.openssl
    os.environ.setdefault("OPENSSL_CONF", os.devnull)

    print(run(ssl, "version").strip())
    run(ssl, "list", "-tls-signature-algorithms", expect=SCHEMES)
    run(ssl, "list", "-all-tls-groups", expect=(GROUP,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-pq-compression-", dir=cache) as temporary:
            work = Path(temporary)
            root = authority(ssl, work, "ML-DSA-65")
            issuing_ca = intermediate(ssl, work, root)
            wrong_root = authority(ssl, work, "ED25519")[0]
            identities = {
                scheme: compression_leaf(ssl, work, "ML-DSA-" + scheme[-2:], issuing_ca)
                for scheme in SCHEMES
            }
            identities["ed25519"] = compression_leaf(ssl, work, "ED25519", issuing_ca)

            for scheme in (*SCHEMES, "ed25519"):
                identity = identities[scheme]
                for suite in SUITES:
                    test_matrix(armor, ssl, work, root, issuing_ca, identity, scheme, suite, wrong_root)
            test_selected_path(armor, ssl, work, root, issuing_ca, identities["ed25519"], wrong_root)
            test_peer_disabled_fallback(
                armor,
                ssl,
                work,
                root,
                issuing_ca,
                identities["ed25519"],
                "ed25519",
            )
            if args.measure:
                measure_local(armor, ssl, work, root, issuing_ca, identities)

    finally:
        os.umask(old_umask)

    print("PASS 8 selected-path sessions with extra and duplicate certificates, two anchor orders and 1 trust refusal")
    print("PASS 36 ML-DSA-leaf matrix sessions: 3 schemes x 3 suites x direct/HRR x offered/not offered")
    print("PASS 12 Ed25519-leaf matrix sessions: 3 suites x direct/HRR x offered/not offered; compression checked")
    print("PASS 1 offered-but-disabled fallback session; 4 expected rejects (wrong CA/name for ML-DSA and Ed25519)")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor PQ compression interop: {exc}")
