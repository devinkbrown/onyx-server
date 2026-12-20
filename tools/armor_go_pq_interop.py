#!/usr/bin/env python3
"""Exercise Armor ML-DSA TLS with an independent Go standard-library peer.

    GOCACHE=$PWD/.zig-cache/rmap-bogo/gocache python3 -B \
      tools/armor_go_pq_interop.py /path/to/armor --go /path/to/go

The Go peer is built with CGO disabled, local toolchain selection, no workspace,
and network module access disabled. All temporary keys, certificates, logs, and
the peer executable live under .zig-cache/rmap-bogo and are removed at exit.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
GO_SOURCE = ROOT / "tools" / "armor_go_pq_peer.go"
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
SIGNATURE_IDS = {"mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906, "decline": 0}
ISSUER_SIGNATURE_ID = 0x0905
GROUP_ID = 0x11EC
TLS13_CIPHERS = {0x1301, 0x1302, 0x1303}
ECHO = b"armor-go-pq-peer-echo\n"


def go_env(cache: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "CGO_ENABLED": "0",
        "GOTOOLCHAIN": "local",
        "GOWORK": "off",
        "GOPROXY": "off",
    })
    env.setdefault("GOCACHE", str(cache / "gocache"))
    return env


def build_peer(go: Path, output: Path, env: dict[str, str]) -> None:
    result = subprocess.run(
        (str(go), "build", "-trimpath", "-buildvcs=false", "-o", str(output), str(GO_SOURCE)),
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=180,
        text=True,
    )
    pq.check(result.returncode == 0, "Go peer build failed", result.stdout)
    pq.check(output.is_file(), "Go peer build produced no executable", result.stdout)


def read_peer_report(log: Path) -> dict:
    lines = [line for line in log.read_text(encoding="utf-8", errors="replace").splitlines()
             if line.startswith("{")]
    pq.check(len(lines) == 1, "expected exactly one Go peer report", log.read_text(errors="replace"))
    try:
        value = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid Go peer report: {exc}\n{log.read_text(errors='replace')[-3000:]}") from exc
    pq.check(type(value) is dict, "Go peer report was not an object", repr(value))
    return value


def check_go_state(value: dict, *, expected_hrr: bool, local_cert_count: int,
                   peer_cert_count: int, verified_chain_count: int, echo_verified: bool) -> None:
    pq.check(value.get("version") == 0x0304 and value.get("handshake_complete") is True,
             "Go peer did not complete TLS 1.3", repr(value))
    pq.check(value.get("cipher_suite") in TLS13_CIPHERS,
             "Go peer selected an unexpected TLS 1.3 cipher", repr(value))
    pq.check(value.get("curve_id") == GROUP_ID,
             "Go peer selected an unexpected key exchange", repr(value))
    pq.check((value.get("alpn"), value.get("server_name")) == ("irc", "localhost"),
             "Go peer observed wrong ALPN or SNI", repr(value))
    pq.check(value.get("hello_retry_request") is expected_hrr and value.get("did_resume") is False,
             "Go peer observed wrong HRR or resumption state", repr(value))
    pq.check(value.get("local_certificate_count") == local_cert_count and
             value.get("local_certificate_matches") is True,
             "Go peer local certificate observation mismatch", repr(value))
    pq.check(value.get("peer_certificate_count") == peer_cert_count and
             value.get("verified_chain_count") == verified_chain_count,
             "Go peer verification observation mismatch", repr(value))
    pq.check(value.get("echo_verified") is echo_verified,
             "Go peer echo result mismatch", repr(value))


def check_armor_client_json(value: dict, scheme: str, expected_hrr: bool) -> None:
    cipher = value.get("cipher")
    pq.check(type(cipher) is dict and cipher.get("id") in TLS13_CIPHERS and
             cipher.get("name") in pq.SUITES,
             "unexpected actual Armor cipher selection", repr(value))
    pq.check_session_json(
        value,
        scheme,
        cipher["name"],
        alpn="irc",
        ech_accepted=None,
        hello_retry_request=expected_hrr,
    )
    certificate = value.get("certificate")
    pq.check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [ISSUER_SIGNATURE_ID],
             "wrong ML-DSA-65 issuer signature observation", repr(certificate))


def test_go_server(armor: Path, peer: Path, work: Path, variant: str, initial_shares: int) -> None:
    expect_hrr = initial_shares == 0
    addr = pq.address()
    root = work / f"go-server-{variant}-{initial_shares}.pem"
    server_log = work / f"go-server-{variant}-{initial_shares}.log"
    with pq.process(server_log, str(peer), "server", addr, str(root), str(expect_hrr).lower(), variant) as server:
        pq.until(server, server_log, b"LISTENING")
        pq.check(root.is_file(), "Go server did not export its public root", server_log.read_text())
        try:
            value = pq.run_json(
                str(armor), "s_client", "-connect", addr, "-servername", "localhost",
                "-CAfile", str(root), "-groups", pq.GROUP, "-initial-shares", str(initial_shares),
                "-alpn", "irc", "-require-mldsa", "-require-mldsa-issuers", "-json",
            )
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}\nGo server log:\n{server_log.read_text(errors='replace')}") from exc
        check_armor_client_json(value, variant, expect_hrr)
        pq.check(server.wait(timeout=10) == 0, "Go TLS server failed", server_log.read_text())
        peer_report = read_peer_report(server_log)
        check_go_state(peer_report, expected_hrr=expect_hrr, local_cert_count=1,
                       peer_cert_count=0, verified_chain_count=0, echo_verified=False)
        expected_id = SIGNATURE_IDS[variant]
        pq.check(peer_report.get("signature_id") == expected_id and
                 peer_report.get("signature_name") == variant,
                 "Go server report does not match its pinned ML-DSA scheme", repr(peer_report))
    mode = "HRR" if expect_hrr else "direct"
    print(f"PASS Armor client <- Go {variant} server, {mode}, cipher={value['cipher']['name']}")


def test_go_client(armor: Path, peer: Path, work: Path, server_identity: tuple[Path, Path],
                   ca: tuple[Path, Path], variant: str) -> None:
    addr = pq.address()
    armor_log = work / f"armor-server-{variant}.log"
    peer_log = work / f"go-client-{variant}.log"
    cert, key = server_identity
    with pq.process(
        armor_log,
        str(armor), "s_server", "-accept", addr, "-cert", str(cert), "-key", str(key),
        "-alpn", "irc", "-groups", pq.GROUP, "-request-client-cert",
        "-allow-mldsa-client-cert", "-naccept", "1",
    ) as server:
        pq.until(server, armor_log, b"ACCEPT ")
        with pq.process(peer_log, str(peer), "client", addr, str(ca[0]), variant) as client:
            pq.check(client.wait(timeout=20) == 0, "Go TLS client failed", peer_log.read_text(errors="replace"))
        peer_report = read_peer_report(peer_log)
        expected_local_count = 0 if variant == "decline" else 1
        check_go_state(peer_report, expected_hrr=False, local_cert_count=expected_local_count,
                       peer_cert_count=1, verified_chain_count=1, echo_verified=True)
        expected_scheme = SIGNATURE_IDS[variant]
        pq.check(peer_report.get("signature_id") == expected_scheme,
                 "Go client report has wrong CertificateVerify scheme", repr(peer_report))
        pq.check(server.wait(timeout=10) == 0, "Armor s_server failed", armor_log.read_text(errors="replace"))

    summary = armor_log.read_text(encoding="utf-8", errors="replace")
    pq.check(f"DONE echoed {len(ECHO)} bytes" in summary and pq.GROUP in summary and "ALPN      : irc" in summary,
             "Armor server did not finish the hybrid echo", summary)
    if variant == "decline":
        pq.check("Client proof:" not in summary, "Armor recorded a proof after Go declined", summary)
    else:
        pq.check(f"Client proof: {variant}" in summary, "Armor did not record the Go ML-DSA proof", summary)
    cipher_line = next((line.strip() for line in summary.splitlines() if line.startswith("Cipher    : ")), "")
    pq.check(cipher_line, "Armor server did not report its actual cipher", summary)
    print(f"PASS Go client {variant} -> Armor server, {cipher_line}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--go", required=True, type=Path, help="pinned Go 1.27.5 executable")
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()
    armor, go = args.armor.resolve(), args.go.resolve()
    pq.check(armor.is_file(), "Armor executable does not exist", str(armor))
    pq.check(go.is_file(), "Go executable does not exist", str(go))

    cache = ROOT / ".zig-cache" / "rmap-bogo"
    cache.mkdir(parents=True, exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        env = go_env(cache)
        version = subprocess.run((str(go), "version"), env=env, cwd=ROOT, capture_output=True,
                                 timeout=10, text=True)
        version_match = re.search(r"\bgo version go(\d+)\.(\d+)(?:\.(\d+))?\b", version.stdout)
        pq.check(version.returncode == 0 and version_match is not None and
                 (int(version_match.group(1)), int(version_match.group(2))) >= (1, 27),
                 "Go 1.27 or newer is required", version.stdout + version.stderr)
        print(version.stdout.strip())

        with tempfile.TemporaryDirectory(prefix="armor-go-pq-build-", dir=cache) as build_temp:
            peer = Path(build_temp) / "armor_go_pq_peer"
            build_peer(go, peer, env)
            with tempfile.TemporaryDirectory(prefix="armor-go-pq-interop-", dir=cache) as interop_temp:
                work = Path(interop_temp)
                classical = pq.authority(args.openssl, work, "ED25519")
                server_identity = pq.leaf(args.openssl, work, "ED25519", classical)

                failures: list[str] = []
                server_passes = 0
                for variant in SCHEMES:
                    for initial_shares in (1, 0):
                        label = f"Go server {variant}, initial-shares={initial_shares}"
                        try:
                            test_go_server(armor, peer, work, variant, initial_shares)
                            server_passes += 1
                        except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                            failures.append(f"{label}: {exc}")
                            print(f"FAIL {label}: {exc}")

                client_passes = 0
                for variant in (*SCHEMES, "decline"):
                    label = f"Go client {variant}"
                    try:
                        test_go_client(armor, peer, work, server_identity, classical, variant)
                        client_passes += 1
                    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
                        failures.append(f"{label}: {exc}")
                        print(f"FAIL {label}: {exc}")

        if failures:
            raise RuntimeError(
                f"interop cases passed: {server_passes}/6 Go-server handshakes and "
                f"{client_passes}/4 Go-client echoes; {len(failures)} failed\n" + "\n".join(failures)
            )
        print("PASS Go standard-library ML-DSA interop: 6 server handshakes (3 direct, 3 HRR) and 4 client echoes")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor Go PQ interop: {exc}")
