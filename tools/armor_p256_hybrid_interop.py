#!/usr/bin/env python3
"""Exercise Armor's RFC 10024 P-256 + ML-KEM-768 TLS group.

    python3 -B tools/armor_p256_hybrid_interop.py /path/to/armor \
        [--openssl /path/to/openssl] [--mldsa-peer]

All network traffic stays on loopback. OpenSSL and SunJSSE act as servers for
Armor's client role; OpenSSL and SunJSSE act as verified clients for Armor's
server role. Disposable certificates and generated Java classes stay under this
repository's .zig-cache and are removed at exit. Private-key material is never
printed.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from armor_flight_measure import peer as flight_peer
from armor_pq_interop import (
    ROOT,
    address,
    authority,
    check,
    check_session_json,
    leaf,
    process,
    run,
    run_json,
    until,
)

GROUP = "SecP256r1MLKEM768"
GROUP_ID = 0x11EB
CLASSICAL_GROUP = "X25519"
OTHER_HYBRID_GROUP = "X25519MLKEM768"
SUITE = "TLS_AES_128_GCM_SHA256"
SUITE_ID = 0x1301
ECHO = b"armor-p256-hybrid-echo\n"
PRIVATE_NAME = "localhost"


def check_armor_session(report, issuer_id: int, retry: bool) -> None:
    # The shared checker keeps the common TLS/X.509 contract. Check actual ALPN
    # and HRR fields as exact expectations, alongside the selected group ID.
    check_session_json(
        report,
        "ed25519" if issuer_id == 0x0807 else "mldsa65",
        SUITE,
        GROUP,
        GROUP_ID,
        alpn="irc",
        ech_accepted=None,
        hello_retry_request=retry,
    )
    check(report.get("proof_source") == "x509", "peer proof is not trusted X.509", repr(report))
    check(report.get("group") == {"name": GROUP, "id": GROUP_ID},
          "wrong G5 group name or wire ID", repr(report.get("group")))
    check(report.get("cipher") == {"name": SUITE, "id": SUITE_ID},
          "wrong TLS cipher", repr(report.get("cipher")))
    check(report.get("alpn") == "irc", "ALPN irc was not negotiated", repr(report))
    check(report.get("hello_retry_request") is retry, "unexpected direct/HRR result", repr(report))
    check(report.get("resumed") is False, "unexpected resumed session", repr(report))
    certificate = report.get("certificate")
    check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [issuer_id],
          "wrong issuer signature ID", repr(certificate))


def client_args(armor: Path, addr: str, ca: Path, group_list: str, shares: int) -> tuple:
    return (
        armor,
        "s_client",
        "-connect",
        addr,
        "-servername",
        PRIVATE_NAME,
        "-CAfile",
        ca,
        "-groups",
        group_list,
        "-initial-shares",
        str(shares),
        "-alpn",
        "irc",
    )


def armor_client_peer_cases(armor: Path, ca: Path, addr: str, issuer_id: int, peer_name: str) -> None:
    for shares in (1, 0):
        args = client_args(armor, addr, ca, GROUP, shares)
        report = run_json(*args, "-json")
        check_armor_session(report, issuer_id, shares == 0)
        print(f"PASS Armor client to {peer_name}, G5, {'HRR' if shares == 0 else 'direct'}, trusted localhost")

    for incompatible_group in (CLASSICAL_GROUP, OTHER_HYBRID_GROUP):
        refused = run_json(
            *client_args(armor, addr, ca, incompatible_group, 1), "-json",
            reject=True,
            expected=("handshake", "peer_refusal"),
        )
        check(refused.get("class") == "peer_refusal", "incompatible group offer was not refused", repr(refused))
        print(f"PASS Armor client to {peer_name}, strict {incompatible_group} refusal")


def test_armor_client(armor: Path, ssl: str, work: Path, identity, issuer, issuer_id: int) -> None:
    cert, key = identity
    addr, log = address(), work / "openssl-g5-server.log"
    with process(log, ssl, "s_server", "-accept", addr, "-tls1_3", "-groups", GROUP,
                 "-cert", cert, "-key", key, "-alpn", "irc", "-ciphersuites", SUITE,
                 "-www") as server:
        until(server, log, b"ACCEPT")
        armor_client_peer_cases(armor, issuer[0], addr, issuer_id, "OpenSSL")

    # The Java server is launched by armor_flight_measure.peer so the same
    # independently exercised JSSE peer setup serves both test tools.
    with flight_peer(work, "SunJSSE", GROUP, SUITE, cert, key) as (java_addr, java_log):
        armor_client_peer_cases(armor, issuer[0], java_addr, issuer_id, "SunJSSE")
        until_java_count(java_log, b"FINISHED", 2)
        until_java_count(java_log, b"REFUSED", 2)
        output = java_log.read_bytes()
        check(output.count(b"FINISHED") == 2 and output.count(b"REFUSED") == 2,
              "JSSE did not record two trusted handshakes and both strict refusals")


def until_java_count(log: Path, marker: bytes, count: int) -> None:
    deadline = time.monotonic() + 8
    while log.read_bytes().count(marker) < count:
        check(time.monotonic() < deadline, f"JSSE did not record {count} {marker!r} markers")
        time.sleep(0.02)


def test_armor_server_echo(armor: Path, ssl: str, work: Path, identity, issuer) -> None:
    cases = ((GROUP, False), (CLASSICAL_GROUP + ":" + GROUP, True))
    for index, (groups, expect_hrr) in enumerate(cases):
        addr = address()
        server_log = work / f"armor-g5-server-{index}.log"
        client_log = work / f"openssl-g5-client-{index}.log"
        with process(server_log, armor, "s_server", "-accept", addr, "-cert", identity[0],
                     "-key", identity[1], "-groups", GROUP, "-alpn", "irc", "-naccept", "1") as server:
            until(server, server_log, b"ACCEPT ")
            with process(client_log, ssl, "s_client", "-connect", addr,
                         "-servername", PRIVATE_NAME, "-verify_hostname", PRIVATE_NAME,
                         "-verify_return_error", "-CAfile", issuer[0], "-groups", groups,
                         "-alpn", "irc", "-tls1_3", "-ciphersuites", SUITE,
                         "-brief", "-msg", interactive=True) as client:
                check(client.stdin is not None, "OpenSSL client stdin was not opened")
                client.stdin.write(ECHO)
                client.stdin.flush()
                until(client, client_log, ECHO)
                client.stdin.close()
                check(client.wait(timeout=12) == 0, "OpenSSL failed to complete Armor echo",
                      client_log.read_text(errors="replace"))
            check(server.wait(timeout=12) == 0, "Armor server failed after its echo",
                  server_log.read_text(errors="replace"))

        peer_text = client_log.read_text(errors="replace")
        server_text = server_log.read_text(errors="replace")
        check("Verification: OK" in peer_text and f"Verified peername: {PRIVATE_NAME}" in peer_text,
              "OpenSSL did not validate Armor's pinned hostname", peer_text)
        check(f"Negotiated TLS1.3 group: {GROUP}" in peer_text,
              "OpenSSL did not report the exact G5 group", peer_text)
        client_hellos = re.findall(
            r"(?m)^>>> TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ClientHello\s*$", peer_text
        )
        server_hellos = re.findall(
            r"(?m)^<<< TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ServerHello\s*$", peer_text
        )
        expected_messages = 2 if expect_hrr else 1
        check(len(client_hellos) == expected_messages and len(server_hellos) == expected_messages,
              "OpenSSL ClientHello/ServerHello counts do not prove the requested direct/HRR flow",
              f"ClientHello={len(client_hellos)}, ServerHello={len(server_hellos)}")
        check(ECHO.decode("ascii").rstrip() in peer_text and f"DONE echoed {len(ECHO)} bytes" in server_text,
              "application echo did not complete", server_text)
        check(f"Group     : {GROUP} (0x{GROUP_ID:04x})" in server_text and "ALPN      : irc" in server_text,
              "Armor server did not report exact group ID and ALPN", server_text)
        print(f"PASS Armor server, trusted OpenSSL client, {'HRR' if expect_hrr else 'direct'} G5 echo")


def test_armor_server_jsse_echo(armor: Path, work: Path, identity, issuer) -> None:
    addr = address()
    server_log = work / "armor-g5-jsse-server.log"
    host, port = addr.rsplit(":", 1)
    with process(server_log, armor, "s_server", "-accept", addr, "-cert", identity[0],
                 "-key", identity[1], "-groups", GROUP, "-alpn", "irc", "-naccept", "1") as server:
        until(server, server_log, b"ACCEPT ")
        result = subprocess.run(
            ("java", "-cp", str(work), "ArmorJssePeer", "client", host, port,
             str(issuer[0]), GROUP, PRIVATE_NAME),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=20, text=True,
        )
        output = result.stdout
        check(result.returncode == 0 and "VERIFY_OK PEER=CN=localhost" in output and
              "PROTOCOL=TLSv1.3" in output and "ALPN=irc" in output and
              f"ECHO_OK {len(ECHO)}" in output,
              "JSSE did not verify and echo through Armor's G5 server", output)
        check(server.wait(timeout=12) == 0, "Armor server failed after the JSSE echo",
              server_log.read_text(errors="replace"))
    server_text = server_log.read_text(errors="replace")
    check(f"Group     : {GROUP} (0x{GROUP_ID:04x})" in server_text and
          "ALPN      : irc" in server_text and f"DONE echoed {len(ECHO)} bytes" in server_text,
          "Armor server did not complete the JSSE G5 echo", server_text)
    print("PASS Armor server, trusted SunJSSE client, direct G5 echo")


def test_armor_server_strict_refusal(armor: Path, ssl: str, work: Path, identity, issuer) -> None:
    for index, incompatible_group in enumerate((CLASSICAL_GROUP, OTHER_HYBRID_GROUP)):
        addr = address()
        server_log = work / f"armor-g5-strict-server-{index}.log"
        with process(server_log, armor, "s_server", "-accept", addr, "-cert", identity[0],
                     "-key", identity[1], "-groups", GROUP, "-alpn", "irc", "-naccept", "1") as server:
            until(server, server_log, b"ACCEPT ")
            result = subprocess.run(
                (ssl, "s_client", "-connect", addr, "-servername", PRIVATE_NAME,
                 "-verify_hostname", PRIVATE_NAME, "-verify_return_error", "-CAfile", str(issuer[0]),
                 "-groups", incompatible_group, "-alpn", "irc", "-tls1_3", "-ciphersuites", SUITE,
                 "-brief", "-msg"),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=20, text=True,
            )
            output = result.stdout
            check(result.returncode != 0 and "Verify return code: 0 (ok)" not in output and
                  "Negotiated TLS1.3 group: " not in output and
                  ("handshake_failure" in output or "alert handshake failure" in output.lower() or
                   "alert number 40" in output.lower()),
                  f"{incompatible_group} OpenSSL client succeeded against G5-only Armor server", output)
            check(server.wait(timeout=12) == 0,
                  "Armor server did not finish its single strict-refusal attempt",
                  server_log.read_text(errors="replace"))
            server_text = server_log.read_text(errors="replace")
            check("connection error: UnsupportedGroup" in server_text and "DONE echoed" not in server_text,
                  "Armor did not observe and log the unsupported peer group", server_text)
        print(f"PASS Armor server, strict {incompatible_group} refusal")


def test_mldsa_peer(armor: Path, ssl: str, work: Path) -> None:
    issuer = authority(ssl, work, "ML-DSA-65")
    identity = leaf(ssl, work, "ML-DSA-65", issuer)
    cert, key = identity
    addr, log = address(), work / "openssl-mldsa-g5-server.log"
    with process(log, ssl, "s_server", "-accept", addr, "-tls1_3", "-groups", GROUP,
                 "-cert", cert, "-key", key, "-alpn", "irc", "-ciphersuites", SUITE,
                 "-www") as server:
        until(server, log, b"ACCEPT")
        report = run_json(
            *client_args(armor, addr, issuer[0], GROUP, 1),
            "-require-mldsa", "-require-mldsa-issuers", "-json",
        )
    check_session_json(
        report,
        "mldsa65", SUITE, GROUP, GROUP_ID,
        alpn="irc", ech_accepted=None, hello_retry_request=False,
    )
    check(report.get("peer_signature") == {"name": "mldsa65", "id": 0x0905} and
          report.get("certificate", {}).get("issuer_signature_ids") == [0x0905] and
          report.get("proof_source") == "x509" and report.get("alpn") == "irc",
          "ML-DSA peer did not pass strict proof and issuer checks", repr(report))
    print("PASS optional locally issued ML-DSA-65 peer proof and issuer verification on G5")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--mldsa-peer", action="store_true",
                        help="also validate a public ML-DSA-65 peer certificate and issuer")
    args = parser.parse_args()
    armor = args.armor.resolve()
    check(armor.is_file(), "Armor binary does not exist", str(armor))
    ssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    version = run(ssl, "version").strip()
    check(version.startswith("OpenSSL 3.5."), "G5 interop requires OpenSSL 3.5", version)
    print(version)
    run(ssl, "list", "-all-tls-groups", expect=(GROUP,))
    java_version = run("java", "-version")
    javac_version = run("javac", "-version")
    check(re.search(r"\b25(?:\.\d+)?\b", java_version) is not None and "25" in javac_version,
          "G5 JSSE interop requires Java 25", java_version + javac_version)
    print(java_version.splitlines()[0])

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-p256-hybrid-", dir=cache) as temp:
            work = Path(temp)
            run("javac", "-d", work, Path(__file__).with_name("ArmorJssePeer.java"))
            issuer = authority(ssl, work, "ED25519")
            identity = leaf(ssl, work, "ED25519", issuer)
            run(ssl, "pkcs8", "-topk8", "-nocrypt", "-in", identity[1], "-outform", "DER",
                "-out", work / "peer.pk8")
            test_armor_client(armor, ssl, work, identity, issuer, 0x0807)
            test_armor_server_echo(armor, ssl, work, identity, issuer)
            test_armor_server_jsse_echo(armor, work, identity, issuer)
            test_armor_server_strict_refusal(armor, ssl, work, identity, issuer)
            if args.mldsa_peer:
                test_mldsa_peer(armor, ssl, work)
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor P-256 hybrid TLS interop: {exc}")
