#!/usr/bin/env python3
"""Exercise Armor ECH against an independent OpenSSL 4 peer.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_ech_interop.py /path/to/armor \
        --openssl /path/to/openssl-4/apps/openssl

The harness uses loopback only. All keys and certificates are generated in a
private, disposable directory below this repository's .zig-cache. It prints
no private-key or credential material.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from armor_pq_interop import (
    address,
    authority,
    check,
    check_diagnostic,
    check_session_json,
    leaf,
    process,
    run,
    run_json,
    SUITES,
    until,
)

ROOT = Path(__file__).resolve().parents[1]
GROUP = "X25519MLKEM768"
GROUP_ID = 4588
GROUPS = {
    GROUP: GROUP_ID,
    "SecP256r1MLKEM768": 0x11EB,
}
PUBLIC_NAME = "cover.example.test"
PRIVATE_NAME = "localhost"
ECHO = b"armor-ech-interop-echo\n"
HPKE_SUITES = (
    ("0x20,1,1", "AES-128-GCM"),
    ("0x20,1,3", "ChaCha20-Poly1305"),
)
SIGNATURES = {
    "ED25519": ("ed25519", 0x0807),
    "ML-DSA-65": ("mldsa65", 0x0905),
}


def openssl_ech_config(ssl: str, work: Path, suite: str, stem: str) -> tuple[Path, Path, str]:
    """Create a server ECH key and an OpenSSL s_client config-list value."""
    pem = work / f"{stem}.ech.pem"
    run(ssl, "ech", "-public_name", PUBLIC_NAME, "-suite", suite, "-out", pem)
    text = pem.read_text(encoding="ascii")
    match = re.search(
        r"-----BEGIN ECHCONFIG-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END ECHCONFIG-----",
        text,
    )
    check(match is not None, "OpenSSL did not write one ECHCONFIG PEM block")
    encoded = "".join(match.group(1).split())
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise RuntimeError("OpenSSL wrote malformed ECHCONFIG base64") from exc
    check(bool(raw), "OpenSSL wrote an empty ECH configuration")
    raw_path = work / f"{stem}.ech.bin"
    raw_path.write_bytes(raw)
    return pem, raw_path, base64.b64encode(raw).decode("ascii")


def armor_client_case(armor: Path, ssl: str, work: Path, identity, issuer, scheme: str,
                      signature_id: int, hpke_suite: str, hpke_name: str, shares: str,
                      group: str, group_id: int) -> None:
    cert, _key = identity
    server_ech, raw_config, _config_list = openssl_ech_config(
        ssl, work, hpke_suite, f"openssl-{scheme}-{hpke_name}"
    )
    addr = address()
    server_log = work / f"openssl-server-{scheme}-{hpke_name}-{shares}.log"
    with process(
        server_log,
        ssl,
        "s_server",
        "-accept",
        addr,
        "-www",
        "-tls1_3",
        "-cert",
        cert,
        "-key",
        identity[1],
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        server_ech,
        "-naccept",
        "2",
    ) as server:
        until(server, server_log, b"ACCEPT")
        args = (
            armor,
            "s_client",
            "-connect",
            addr,
            "-servername",
            PRIVATE_NAME,
            "-name",
            PRIVATE_NAME,
            "-CAfile",
            issuer[0],
            "-groups",
            group,
            "-alpn",
            "irc",
            "-ech",
            raw_config,
            "-initial-shares",
            shares,
        )
        proof_flags = ("-require-mldsa", "-require-mldsa-issuers") if scheme == "mldsa65" else ()
        run(*args, *proof_flags, "-brief", expect=("Verify return code: 0 (ok)",))
        report = run_json(*args, *proof_flags, "-json")

    # Reuse the PQ interop checker for the common native TLS/X.509 report
    # contract, then assert all ECH- and case-specific fields on the source.
    cipher = report.get("cipher")
    check(type(cipher) is dict and cipher.get("name") in SUITES,
          "unexpected negotiated TLS 1.3 cipher", repr(cipher))
    check_session_json(
        report,
        scheme,
        cipher["name"],
        group,
        group_id,
        alpn="irc",
        ech_accepted=True,
        hello_retry_request=shares == "0",
    )
    check(report.get("proof_source") == "x509", "ECH peer did not use trusted X.509 proof", repr(report))
    check(report.get("ech_accepted") is True, "Armor did not report ECH accepted", repr(report))
    check(report.get("alpn") == "irc", "Armor did not negotiate ALPN irc", repr(report))
    check(report.get("hello_retry_request") is (shares == "0"),
          "unexpected direct/HRR result", repr(report))
    signature = report.get("peer_signature")
    check(type(signature) is dict and (signature.get("name"), signature.get("id")) ==
          (scheme, signature_id), "wrong peer proof ID", repr(signature))
    certificate = report.get("certificate")
    check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [signature_id],
          "wrong X.509 issuer signature ID", repr(certificate))
    group_report = report.get("group")
    check(type(group_report) is dict and (group_report.get("name"), group_report.get("id")) == (group, group_id),
          "wrong negotiated ECH group", repr(group_report))
    check(report.get("resumed") is False, "ECH interop unexpectedly resumed a session", repr(report))
    print(f"PASS Armor client ECH {scheme}, {hpke_name}, {'HRR' if shares == '0' else 'direct'}")


def reverse_echo(armor: Path, ssl: str, work: Path, identity, issuer, config: Path,
                 config_key: Path, config_list: str, server_group: str, groups: str, label: str) -> None:
    addr = address()
    server_log = work / f"armor-server-{label}.log"
    client_log = work / f"openssl-client-{label}.log"
    with process(
        server_log,
        armor,
        "s_server",
        "-accept",
        addr,
        "-cert",
        identity[0],
        "-key",
        identity[1],
        "-groups",
        server_group,
        "-alpn",
        "irc",
        "-ech-config",
        config,
        "-ech-key",
        config_key,
        "-naccept",
        "1",
    ) as server:
        until(server, server_log, b"ACCEPT")
        with process(
            client_log,
            ssl,
            "s_client",
            "-connect",
            addr,
            "-servername",
            PRIVATE_NAME,
            "-verify_hostname",
            PRIVATE_NAME,
            "-verify_return_error",
            "-CAfile",
            issuer[0],
            "-groups",
            groups,
            "-alpn",
            "irc",
            "-ech_config_list",
            config_list,
            "-tls1_3",
            "-brief",
            interactive=True,
        ) as client:
            check(client.stdin is not None, "OpenSSL client stdin was not opened")
            client.stdin.write(ECHO)
            client.stdin.flush()
            until(client, client_log, ECHO)
            client.stdin.close()
            check(client.wait(timeout=8) == 0, "OpenSSL ECH client failed", client_log.read_text(errors="replace"))

    client_text = client_log.read_text(errors="replace")
    server_text = server_log.read_text(errors="replace")
    check("Verification: OK" in client_text and f"Verified peername: {PRIVATE_NAME}" in client_text,
          "OpenSSL did not verify the pinned Armor server hostname", client_text)
    check(ECHO.decode("ascii").rstrip() in client_text,
          "OpenSSL did not receive the echo", client_text)
    check("Negotiated TLS1.3 group: " + server_group in client_text,
          "OpenSSL did not negotiate the exact hybrid group", client_text)
    check(re.search(r"(?m)^ECH\s*:\s*accepted\s*$", server_text) is not None,
          "Armor did not log an exact ECH accepted result", server_text)
    check("ECH       : not accepted" not in server_text,
          "Armor logged ECH as not accepted", server_text)
    check(f"DONE echoed {len(ECHO)} bytes" in server_text and f"ALPN      : irc" in server_text and
          f"Group     : {server_group}" in server_text,
          "Armor did not finish a trusted hybrid irc echo", server_text)
    print(f"PASS OpenSSL client ECH, pinned {PRIVATE_NAME}, hybrid irc echo ({label})")


def stale_config_rejection(armor: Path, ssl: str, work: Path, group: str) -> None:
    ca = authority(ssl, work, "ED25519")
    cert = work / "cover.pem"
    key = work / "cover.key"
    csr = work / "cover.csr"
    ext = work / "cover.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:cover.example.test,DNS:private.example.test\n",
        encoding="ascii",
    )
    run(ssl, "genpkey", "-algorithm", "ED25519", "-out", key)
    run(ssl, "req", "-new", "-key", key, "-out", csr, "-subj", "/CN=cover.example.test")
    run(ssl, "x509", "-req", "-in", csr, "-CA", ca[0], "-CAkey", ca[1],
        "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", cert)
    stale_config, stale_key = work / "stale.ech", work / "stale.ech.key"
    run(armor, "ech-gen", "-public-name", PUBLIC_NAME, "-config-out", stale_config,
        "-key-out", stale_key)
    live_ech, _raw_config, _config_list = openssl_ech_config(
        ssl, work, HPKE_SUITES[0][0], "live-rejection"
    )

    addr = address()
    server_log = work / "openssl-stale-server.log"
    with process(
        server_log,
        ssl,
        "s_server",
        "-accept",
        addr,
        "-www",
        "-tls1_3",
        "-cert",
        cert,
        "-key",
        key,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        live_ech,
    ) as server:
        until(server, server_log, b"ACCEPT")
        result = subprocess.run(
            (
                str(armor),
                "s_client",
                "-connect",
                addr,
                "-servername",
                "private.example.test",
                "-name",
                "private.example.test",
                "-CAfile",
                str(ca[0]),
                "-groups",
                group,
                "-alpn",
                "irc",
                "-ech",
                str(stale_config),
                "-json",
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            text=True,
        )
        check_diagnostic(result, expected=("handshake", "ech"))
        until(server, server_log, b"SSL alert number 121")
    server_text = server_log.read_text(errors="replace")
    check(re.search(r"(?m)^.*SSL alert number 121\s*$", server_text) is not None,
          "OpenSSL did not receive the actual ECH-required alert 121", server_text)
    check("CONNECTION ESTABLISHED" not in server_text,
          "stale ECH config unexpectedly established a connection", server_text)
    print("PASS stale ECH config rejected with handshake/ech and TLS alert 121")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--group", choices=tuple(GROUPS), default=GROUP)
    args = parser.parse_args()
    armor = args.armor.resolve()
    ssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    version = run(ssl, "version").strip()
    check(version.startswith("OpenSSL 4."), "ECH harness requires the supplied OpenSSL 4 binary", version)
    group, group_id = args.group, GROUPS[args.group]
    print(version)
    run(ssl, "list", "-tls-signature-algorithms", expect=("mldsa65",))
    run(ssl, "list", "-all-tls-groups", expect=(group,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="armor-ech-interop-", dir=cache) as temp:
        work = Path(temp)
        identities = {}
        for algorithm, (scheme, signature_id) in SIGNATURES.items():
            issuer = authority(ssl, work, algorithm)
            identity = leaf(ssl, work, algorithm, issuer)
            identities[scheme] = (identity, issuer, signature_id)
        for scheme, (identity, issuer, signature_id) in identities.items():
            for hpke_suite, hpke_name in HPKE_SUITES:
                for shares in ("1", "0"):
                    armor_client_case(armor, ssl, work, identity, issuer, scheme, signature_id,
                                      hpke_suite, hpke_name, shares, group, group_id)

        identity, issuer, _signature_id = identities["ed25519"]
        armor_config, armor_key = work / "armor.ech", work / "armor.ech.key"
        run(armor, "ech-gen", "-public-name", PUBLIC_NAME, "-config-out", armor_config,
            "-key-out", armor_key)
        config_list = base64.b64encode(armor_config.read_bytes()).decode("ascii")
        reverse_echo(armor, ssl, work, identity, issuer, armor_config, armor_key,
                     config_list, group, group, "hybrid-direct")
        reverse_echo(armor, ssl, work, identity, issuer, armor_config, armor_key,
                     config_list, group, "X25519:" + group, "hybrid-HRR-capable")

        stale_config_rejection(armor, ssl, work, group)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor ECH TLS interop: {exc}")
