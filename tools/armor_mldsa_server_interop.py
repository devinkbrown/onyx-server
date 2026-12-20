#!/usr/bin/env python3
"""Accept the next-major Armor ML-DSA TLS server with independent peers.

    GOCACHE=$PWD/.zig-cache/rmap-bogo/gocache python3 -B \
      tools/armor_mldsa_server_interop.py \
      --server .zig-cache/rmap-v2-dev-server \
      --armor .zig-cache/rmap-ccs-client/armor-safe \
      --go .zig-cache/rmap-bogo/go/bin/go [--openssl openssl]

All network traffic stays on loopback. Disposable Ed25519-rooted ML-DSA
credentials and Go build products are kept under this repository's .zig-cache
with a private umask, then removed. Seed-only PKCS#8 bytes are written only to
the server's stdin and are never printed.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import armor_go_pq_interop as go_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
GROUP = "X25519MLKEM768"
GROUP_ID = 0x11EC
SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)
ECHO = b"armor-mldsa-server-interop-echo\n"
GO_ECHO = go_peer.ECHO
HELLO_RE = re.compile(
    rb"(?m)^>>> TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ClientHello\s*$"
)
SERVER_HELLO_RE = re.compile(
    rb"(?m)^<<< TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], ServerHello\s*$"
)
CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)


def check(condition: bool, reason: str, detail: str = "") -> None:
    pq.check(condition, reason, detail)


def cache_directory() -> Path:
    cache = ROOT / ".zig-cache"
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    return cache


@contextlib.contextmanager
def server_process(
    executable: Path,
    scheme: str,
    action: str,
    root_der: Path,
    leaf_a_der: Path,
    key_input: bytes,
    log: Path,
    leaf_b_der: Path | None = None,
    crl: tuple[Path, int] | None = None,
    refresh_crl: tuple[Path, int] | None = None,
):
    args = [str(executable), scheme, action, str(root_der), str(leaf_a_der)]
    if leaf_b_der is not None:
        args.append(str(leaf_b_der))
    if crl is not None:
        args.extend(("--crl", str(crl[0]), str(crl[1])))
    if refresh_crl is not None:
        args.extend(("--refresh-crl", str(refresh_crl[0]), str(refresh_crl[1])))
    check((action == "renew") == (leaf_b_der is not None), "invalid renewal fixture")
    with log.open("wb") as output:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            check(proc.stdin is not None, "server stdin was unavailable")
            try:
                proc.stdin.write(key_input)
                proc.stdin.flush()
            finally:
                proc.stdin.close()
            addr = wait_listening(proc, log)
            yield proc, addr
        finally:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def wait_listening(proc: subprocess.Popen, log: Path) -> str:
    deadline = time.monotonic() + 12
    while True:
        output = log.read_bytes()
        match = re.search(rb"(?m)^LISTENING (127\.0\.0\.1:[0-9]+)\n", output)
        if match is not None:
            return match.group(1).decode("ascii")
        check(proc.poll() is None and time.monotonic() < deadline,
              "ML-DSA server did not start its loopback listener", output.decode("ascii", "replace"))
        time.sleep(0.02)


def server_result(proc: subprocess.Popen, log: Path, expected: tuple[str, ...], exit_code: int = 0) -> str:
    try:
        status = proc.wait(timeout=15)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("ML-DSA server did not finish its bounded acceptance case") from exc
    output = log.read_text(encoding="ascii", errors="replace")
    lines = tuple(output.splitlines())
    check(status == exit_code, "ML-DSA server returned an unexpected status", output)
    check(len(lines) == len(expected) + 1 and lines[1:] == expected,
          "ML-DSA server emitted unexpected acceptance evidence", output)
    return lines[0]


def pass_line(scheme: str, hrr: bool, generation: str, echoed: int) -> str:
    return (f"PASS scheme={scheme} hrr={'true' if hrr else 'false'} "
            f"generation={generation} echoed={echoed}")


def openssl_client_args(
    ssl_bin: str,
    addr: str,
    ca_cert: Path,
    suite: str,
    hrr: bool,
) -> tuple[str, ...]:
    groups = "X25519:" + GROUP if hrr else GROUP
    return (
        ssl_bin, "s_client", "-connect", addr,
        "-servername", "localhost", "-verify_hostname", "localhost",
        "-verify_return_error", "-CAfile", str(ca_cert),
        "-groups", groups, "-alpn", "irc", "-tls1_3",
        "-ciphersuites", suite, "-msg", "-showcerts",
    )


def check_open_ssl_session(
    raw: bytes,
    expected_cert: Path,
    scheme: str,
    suite: str,
    hrr: bool,
    expected_echo: bytes,
) -> None:
    output = raw.decode("ascii", "replace")
    check(b"Verification: OK" in raw and b"Verified peername: localhost" in raw,
          "OpenSSL did not verify the server chain and localhost name", output)
    check(b"Protocol version: TLSv1.3" in raw or b"New, TLSv1.3," in raw,
          "OpenSSL did not negotiate TLS 1.3", output)
    check(f"Ciphersuite: {suite}".encode("ascii") in raw or
          f"Cipher is {suite}".encode("ascii") in raw,
          "OpenSSL negotiated the wrong TLS 1.3 suite", output)
    check((f"Negotiated TLS1.3 group: {GROUP}".encode("ascii") in raw or
           f"Supported Elliptic Curve: {GROUP}".encode("ascii") in raw or
           f"Server Temp Key: {GROUP}".encode("ascii") in raw),
          "OpenSSL did not report the exact hybrid TLS group", output)
    check(b"ALPN protocol: irc" in raw,
          "OpenSSL did not report negotiated ALPN irc", output)
    signature_lines = [line.strip().lower() for line in output.splitlines()
                       if line.lower().startswith(("signature type:", "peer signature type:"))]
    check(len(signature_lines) == 1 and signature_lines[0].endswith(scheme),
          "OpenSSL did not report the configured ML-DSA peer signature", output)
    hello_count = len(HELLO_RE.findall(raw))
    server_hello_count = len(SERVER_HELLO_RE.findall(raw))
    expected_count = 2 if hrr else 1
    check(hello_count == expected_count and server_hello_count == expected_count,
          "OpenSSL ClientHello/ServerHello counts did not prove the requested direct/HRR flow",
          f"ClientHello={hello_count}, ServerHello={server_hello_count}\n{output[-3000:]}")
    check(expected_echo in raw, "OpenSSL did not receive the complete nonempty TLS echo", output)
    blocks = CERT_RE.findall(raw)
    check(len(blocks) == 1, "OpenSSL did not show exactly the one presented leaf certificate", output)
    try:
        actual_der = ssl.PEM_cert_to_DER_cert(blocks[0].decode("ascii"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError("OpenSSL returned an undecodable server certificate") from exc
    check(actual_der == expected_cert.read_bytes(),
          "OpenSSL observed a certificate different from the expected registry generation")


def openssl_echo(
    ssl_bin: str,
    addr: str,
    ca_cert: Path,
    suite: str,
    hrr: bool,
    expected_cert: Path,
    scheme: str,
    log: Path,
) -> None:
    with pq.process(log, *openssl_client_args(ssl_bin, addr, ca_cert, suite, hrr), interactive=True) as client:
        check(client.stdin is not None, "OpenSSL client stdin was unavailable")
        client.stdin.write(ECHO)
        client.stdin.flush()
        pq.until(client, log, ECHO)
        client.stdin.close()
        check(client.wait(timeout=15) == 0,
              "OpenSSL did not finish the verified echo", log.read_text(errors="replace"))
    raw = log.read_bytes()
    check_open_ssl_session(raw, expected_cert, scheme, suite, hrr, ECHO)


def check_armor_json(value: dict, scheme: str, hrr: bool) -> None:
    cipher = value.get("cipher")
    check(type(cipher) is dict and cipher.get("name") in SUITES,
          "Armor JSON did not report a TLS 1.3 cipher", repr(value))
    pq.check_session_json(
        value, scheme, cipher["name"], GROUP, GROUP_ID,
        alpn="irc", ech_accepted=None, hello_retry_request=hrr,
    )
    certificate = value.get("certificate")
    check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [0x0807],
          "Armor JSON did not report the intentionally Ed25519-signed issuer", repr(value))


def armor_client_args(
    armor: Path,
    addr: str,
    ca_cert: Path,
    *,
    name: str = "localhost",
    hrr: bool = False,
    strict_mldsa: bool = True,
    strict_issuers: bool = False,
) -> tuple[str, ...]:
    args = [
        str(armor), "s_client", "-connect", addr, "-servername", name,
        "-CAfile", str(ca_cert), "-groups", GROUP,
        "-initial-shares", "0" if hrr else "1", "-alpn", "irc",
    ]
    if strict_mldsa:
        args.append("-require-mldsa")
    if strict_issuers:
        args.append("-require-mldsa-issuers")
    args.append("-json")
    return tuple(args)


def armor_json_failure(
    armor: Path,
    addr: str,
    ca_cert: Path,
    *,
    name: str = "localhost",
    strict_mldsa: bool = True,
    strict_issuers: bool = False,
    expected: tuple[str, str],
) -> dict:
    return pq.run_json(
        *armor_client_args(
            armor, addr, ca_cert, name=name, strict_mldsa=strict_mldsa,
            strict_issuers=strict_issuers,
        ),
        reject=True,
        expected=expected,
    )


def check_openssl_hrr_failure(raw: bytes, detail: str) -> None:
    hello_count = len(HELLO_RE.findall(raw))
    server_hello_count = len(SERVER_HELLO_RE.findall(raw))
    # Withdrawal happens after HRR and before the final ServerHello. The
    # expected flight is therefore ClientHello1, HRR, ClientHello2, fatal alert.
    check(hello_count == 2 and server_hello_count == 1,
          "OpenSSL refusal did not reach the post-HRR client flight",
          f"ClientHello={hello_count}, ServerHello={server_hello_count}\n{detail[-3000:]}")


def check_leaf(openssl: str, ca: dict[str, Path], leaf: dict[str, Path]) -> None:
    check(mldsa.extension_value(openssl, leaf["pem"], "basicConstraints") == "CA:FALSE",
          "server leaf is not marked CA:FALSE")
    check(mldsa.extension_value(openssl, leaf["pem"], "keyUsage") == "Digital Signature",
          "server leaf does not have digitalSignature-only key usage")
    check(mldsa.extension_value(openssl, leaf["pem"], "extendedKeyUsage") ==
          "TLS Web Server Authentication", "server leaf EKU is not exact")
    check(mldsa.extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:localhost",
          "server leaf SAN is not exactly localhost")
    mldsa.command(openssl, "verify", "-CAfile", ca["cert"], "-purpose", "sslserver", leaf["pem"])


def stable_openssl_matrix(
    server: Path,
    ssl_bin: str,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key_a = identity["key_a"]
        leaf_a = identity["leaf_a"]
        assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
        for suite in SUITES:
            for hrr in (False, True):
                label = f"{scheme} {suite} {'HRR' if hrr else 'direct'}"
                server_log = work / f"stable-openssl-{scheme}-{suite}-{hrr}.server.log"
                client_log = work / f"stable-openssl-{scheme}-{suite}-{hrr}.client.log"
                with server_process(server, scheme, "stable", ca["der"], leaf_a["der"],
                                    key_a["encoded"], server_log) as (proc, addr):
                    openssl_echo(ssl_bin, addr, ca["cert"], suite, hrr, leaf_a["der"], scheme, client_log)
                    listener = server_result(
                        proc, server_log, (pass_line(scheme, hrr, "A", len(ECHO)),),
                    )
                    check(listener.startswith("LISTENING 127.0.0.1:"), "server listener was not loopback")
                print(f"PASS OpenSSL Armor ML-DSA server {label}, verified echo and exact certificate")
                passed += 1
    return passed


def rotation_cases(
    server: Path,
    ssl_bin: str,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key_a, key_b = identity["key_a"], identity["key_b"]
        leaf_a, leaf_b = identity["leaf_a"], identity["leaf_b"]
        assert isinstance(key_a, dict) and isinstance(key_b, dict)
        assert isinstance(leaf_a, dict) and isinstance(leaf_b, dict)
        server_log = work / f"renew-{scheme}.server.log"
        with server_process(
            server, scheme, "renew", ca["der"], leaf_a["der"],
            key_a["encoded"] + key_b["encoded"], server_log, leaf_b["der"],
        ) as (proc, addr):
            openssl_echo(
                ssl_bin, addr, ca["cert"], SUITES[0], True, leaf_a["der"], scheme,
                work / f"renew-{scheme}-a.client.log",
            )
            openssl_echo(
                ssl_bin, addr, ca["cert"], SUITES[0], False, leaf_b["der"], scheme,
                work / f"renew-{scheme}-b.client.log",
            )
            listener = server_result(proc, server_log, (
                pass_line(scheme, True, "A", len(ECHO)),
                pass_line(scheme, False, "B", len(ECHO)),
            ))
            check(listener.startswith("LISTENING 127.0.0.1:"), "renew listener was not loopback")
        print(f"PASS {scheme} renewal retained A through HRR, then served B on the same listener")
        passed += 1
    return passed


def withdrawal_cases(
    server: Path,
    ssl_bin: str,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key_a, leaf_a = identity["key_a"], identity["leaf_a"]
        assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
        server_log = work / f"withdraw-{scheme}.server.log"
        client_log = work / f"withdraw-{scheme}.client.log"
        with server_process(server, scheme, "withdraw", ca["der"], leaf_a["der"],
                            key_a["encoded"], server_log) as (proc, addr):
            with pq.process(
                client_log,
                *openssl_client_args(ssl_bin, addr, ca["cert"], SUITES[0], True),
            ) as client:
                check(client.wait(timeout=15) != 0,
                      "OpenSSL unexpectedly completed a withdrawn-credential handshake",
                      client_log.read_text(errors="replace"))
            peer_text = client_log.read_bytes()
            check_openssl_hrr_failure(peer_text, peer_text.decode("ascii", "replace"))
            check(ECHO not in peer_text, "withdrawn credential produced application echo")
            check(b"CONNECTION ESTABLISHED" not in peer_text and
                  b"no peer certificate available" in peer_text and b"Cipher is (NONE)" in peer_text,
                  "OpenSSL reported a completed verified handshake for withdrawn credentials",
                  peer_text.decode("ascii", "replace"))
            listener = server_result(proc, server_log, ("armor_mldsa_server: WithdrawnCredential",), 1)
            check(listener.startswith("LISTENING 127.0.0.1:"), "withdraw listener was not loopback")
        print(
            f"PASS {scheme} withdrawal reached post-HRR refusal with typed WithdrawnCredential; "
            "no echo or PASS line"
        )
        passed += 1
    return passed


def armor_json_cases(
    server: Path,
    armor: Path,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key_a, leaf_a = identity["key_a"], identity["leaf_a"]
        assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
        for hrr in (False, True):
            server_log = work / f"armor-json-{scheme}-{hrr}.server.log"
            with server_process(server, scheme, "stable", ca["der"], leaf_a["der"],
                                key_a["encoded"], server_log) as (proc, addr):
                value = pq.run_json(*armor_client_args(armor, addr, ca["cert"], hrr=hrr))
                check_armor_json(value, scheme, hrr)
                listener = server_result(proc, server_log, (pass_line(scheme, hrr, "A", 0),))
                check(listener.startswith("LISTENING 127.0.0.1:"), "Armor JSON listener was not loopback")
            print(f"PASS Armor -json client verified {scheme}, {'HRR' if hrr else 'direct'}, Ed25519 issuer")
            passed += 1
    return passed


def armor_negative_cases(
    server: Path,
    armor: Path,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
) -> int:
    key_a, leaf_a = identity["key_a"], identity["leaf_a"]
    assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
    cases = (
        # tls_server.Next intentionally maps identity-provider callback errors
        # to the protocol's fatal internal_error alert.
        ("bad SNI", "other.invalid", True, False, ("handshake", "peer_refusal"), "InternalError"),
        ("no offered ML-DSA", "localhost", False, False,
         ("handshake", "peer_refusal"), "NoCommonSignatureAlgorithms"),
        ("Ed25519 issuer under strict issuer policy", "localhost", True, True,
         ("handshake", "peer_refusal"), "NoCompatibleCertificate"),
    )
    passed = 0
    for label, name, require_mldsa, require_issuers, expected_diag, expected_server_error in cases:
        server_log = work / f"armor-negative-{label.replace(' ', '-')}.server.log"
        with server_process(server, "mldsa65", "stable", ca["der"], leaf_a["der"],
                            key_a["encoded"], server_log) as (proc, addr):
            report = armor_json_failure(
                armor, addr, ca["cert"], name=name, strict_mldsa=require_mldsa,
                strict_issuers=require_issuers, expected=expected_diag,
            )
            check((report.get("stage"), report.get("class")) == expected_diag,
                  f"Armor {label} returned an unexpected typed diagnostic", repr(report))
            listener = server_result(
                proc, server_log, (f"armor_mldsa_server: {expected_server_error}",), 1,
            )
            check(listener.startswith("LISTENING 127.0.0.1:"), "negative-case listener was not loopback")
        print(f"PASS Armor -json rejected {label} with typed client and server errors")
        passed += 1
    return passed


def go_echo_cases(
    server: Path,
    peer: Path,
    work: Path,
    ca: dict[str, Path],
    identities: dict[str, dict[str, object]],
) -> int:
    passed = 0
    for scheme in SCHEMES:
        identity = identities[scheme]
        key_a, leaf_a = identity["key_a"], identity["leaf_a"]
        assert isinstance(key_a, dict) and isinstance(leaf_a, dict)
        server_log = work / f"go-client-{scheme}.server.log"
        peer_log = work / f"go-client-{scheme}.peer.log"
        with server_process(server, scheme, "stable", ca["der"], leaf_a["der"],
                            key_a["encoded"], server_log) as (proc, addr):
            # This server does not request a client certificate. The reusable
            # Go peer's decline mode verifies the server and completes a real
            # echo without pretending a client certificate was negotiated.
            with pq.process(peer_log, str(peer), "client", addr, str(ca["cert"]), "decline") as client:
                check(client.wait(timeout=20) == 0,
                      f"Go client rejected {scheme} server", peer_log.read_text(errors="replace"))
            report = go_peer.read_peer_report(peer_log)
            go_peer.check_go_state(
                report, expected_hrr=False, local_cert_count=0, peer_cert_count=1,
                verified_chain_count=1, echo_verified=True,
            )
            check(report.get("signature_id") == 0 and report.get("signature_name") == "none",
                  "Go peer did not report a declined client certificate", repr(report))
            listener = server_result(
                proc, server_log, (pass_line(scheme, False, "A", len(GO_ECHO)),),
            )
            check(listener.startswith("LISTENING 127.0.0.1:"), "Go listener was not loopback")
        print(f"PASS Go standard-library client completed a verified {scheme} server echo")
        passed += 1
    return passed


def make_credentials(openssl: str, work: Path) -> tuple[dict[str, Path], dict[str, dict[str, object]]]:
    ca = mldsa.create_ca(openssl, work, "ed25519-root", "/CN=Onyx Armor ML-DSA Server Interop CA")
    identities: dict[str, dict[str, object]] = {}
    for scheme in SCHEMES:
        pair: dict[str, object] = {}
        for generation in ("a", "b"):
            key = mldsa.generate_seed_only_key(openssl, work, scheme, f"{scheme}-{generation}")
            leaf = mldsa.issue_leaf(
                openssl, work, ca, key, f"{scheme}-{generation}", "server", san="localhost",
            )
            check_leaf(openssl, ca, leaf)
            pair[f"key_{generation}"] = key
            pair[f"leaf_{generation}"] = leaf
        identities[scheme] = pair
    return ca, identities


def version_checks(openssl: str, go_bin: Path, go_cache: Path) -> tuple[str, str]:
    openssl_version = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    check(openssl_version.startswith(("OpenSSL 3.5.9", "OpenSSL 4.1.1")),
          "this interoperability acceptance requires native OpenSSL 3.5.9 or 4.1.1", openssl_version)
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    check(GROUP in groups, "OpenSSL lacks X25519MLKEM768")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check(all(mldsa.SCHEMES[scheme][0] in algorithms for scheme in SCHEMES),
          "OpenSSL lacks an ML-DSA parameter set")

    env = go_peer.go_env(go_cache)
    env["GOCACHE"] = str(go_cache / "gocache")
    (go_cache / "gocache").mkdir(mode=0o700, parents=True, exist_ok=True)
    version = subprocess.run(
        (str(go_bin), "version"), env=env, cwd=ROOT, capture_output=True,
        timeout=10, text=True, check=False,
    )
    match = re.search(r"\bgo version go(\d+)\.(\d+)(?:\.(\d+))?\b", version.stdout)
    check(version.returncode == 0 and match is not None and
          (int(match.group(1)), int(match.group(2))) >= (1, 27),
          "Go 1.27 or newer is required", version.stdout + version.stderr)
    return openssl_version.splitlines()[0], version.stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="next-major armor_mldsa_server executable")
    parser.add_argument("--armor", required=True, type=Path, help="Armor client executable")
    parser.add_argument("--go", required=True, type=Path, help="Go 1.27 or newer executable")
    parser.add_argument("--openssl", default="openssl",
                        help="native OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    server, armor, go_bin = args.server.resolve(), args.armor.resolve(), args.go.resolve()
    check(server.is_file() and os.access(server, os.X_OK), "server executable is unavailable")
    check(armor.is_file() and os.access(armor, os.X_OK), "Armor client executable is unavailable")
    check(go_bin.is_file() and os.access(go_bin, os.X_OK), "Go executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = cache_directory()
        go_cache = cache / "rmap-bogo"
        go_cache.mkdir(mode=0o700, exist_ok=True)
        openssl_version, go_version = version_checks(openssl, go_bin, go_cache)
        print(openssl_version)
        print(go_version)
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-server-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            ca, identities = make_credentials(openssl, work)
            build_dir = work / "go-build"
            build_dir.mkdir(mode=0o700)
            go_binary = build_dir / "armor_go_pq_peer"
            go_peer.build_peer(go_bin, go_binary, go_peer.go_env(go_cache))

            stable_passes = stable_openssl_matrix(server, openssl, work, ca, identities)
            renewal_passes = rotation_cases(server, openssl, work, ca, identities)
            withdrawal_passes = withdrawal_cases(server, openssl, work, ca, identities)
            armor_passes = armor_json_cases(server, armor, work, ca, identities)
            negative_passes = armor_negative_cases(server, armor, work, ca, identities["mldsa65"])
            go_passes = go_echo_cases(server, go_binary, work, ca, identities)

        check(stable_passes == 18 and renewal_passes == 3 and withdrawal_passes == 3 and
              armor_passes == 6 and negative_passes == 3 and go_passes == 3,
              "interop acceptance pass-count mismatch")
        print(
            "PASS Armor ML-DSA server acceptance: "
            "18 OpenSSL matrix echoes (3 schemes x 3 TLS 1.3 suites x direct/HRR), "
            "3 renewal pairs, 3 withdrawals, 6 Armor JSON handshakes, "
            "3 typed Armor negative cases, and 3 Go client echoes"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA server interop: {exc}")
