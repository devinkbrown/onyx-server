#!/usr/bin/env python3
"""Check Armor TLS with an independent OpenSSL peer.

    python3 -B tools/armor_pq_interop.py /path/to/armor [--openssl openssl] [--sizes]

The harness requires OpenSSL 3.5 or newer with ML-DSA and X25519MLKEM768
enabled. It makes only loopback connections. Keys and certificates live in a
temporary directory under this repository's .zig-cache and are removed on exit.
No private-key material is printed.
"""

from __future__ import annotations

import argparse
import contextlib
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from ssl import PEM_cert_to_DER_cert

ROOT = Path(__file__).resolve().parents[1]
GROUP = "X25519MLKEM768"
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
SUITES = ("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")
ECHO = b"armor-pq-interop-echo\n"


def check(condition, reason, output=""):
    if not condition:
        raise RuntimeError(f"{reason}\n{output[-3000:]}")


def run(*args, reject=False, expect=()):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=30, text=True)
    output = result.stdout
    check(result.returncode == int(reject), f"exit {result.returncode} from {args}", output)
    if reject:
        check("CONNECTED " in output and "Verify return code: 0 (ok)" not in output
              and any(term in output.lower() for term in ("handshake", "alert", "certificate", "signature", "group", "unknownca", "namemismatch"))
              and not any(term in output.lower() for term in ("panic", "usage:", "assertion failed")),
              "expected TLS rejection after TCP connect", output)
    for marker in expect:
        check(marker in output, f"missing {marker!r} in output of {args}", output)
    return output


def address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


def until(proc, log, marker):
    deadline = time.monotonic() + 12
    while marker not in log.read_bytes():
        check(proc.poll() is None and time.monotonic() < deadline,
              f"did not receive {marker!r} from {proc.args}", log.read_text(errors="replace"))
        time.sleep(0.02)


@contextlib.contextmanager
def process(log, *args, interactive=False):
    with log.open("wb") as out:
        proc = subprocess.Popen(args, stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                                stdout=out, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            if proc.stdin:
                proc.stdin.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def authority(ssl, work, alg):
    cert, key = work / f"{alg}.ca.pem", work / f"{alg}.ca.key"
    run(ssl, "genpkey", "-algorithm", alg, "-out", key)
    run(ssl, "req", "-x509", "-new", "-key", key, "-out", cert, "-days", "2",
        "-subj", f"/CN=Armor {alg} interop CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return cert, key


def leaf(ssl, work, alg, issuer, client=False):
    cert, key, csr, ext = (work / f"{alg}-{issuer[0].stem}-{client}.{ext}"
                           for ext in ("pem", "key", "csr", "ext"))
    purpose = "clientAuth" if client else "serverAuth"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage={purpose}\nsubjectAltName=DNS:localhost\n", encoding="ascii")
    run(ssl, "genpkey", "-algorithm", alg, "-out", key)
    run(ssl, "req", "-new", "-key", key, "-out", csr, "-subj", "/CN=localhost")
    run(ssl, "x509", "-req", "-in", csr, "-CA", issuer[0], "-CAkey", issuer[1],
        "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", cert)
    return cert, key


def test_client(armor, ssl, work, identity, issuer, scheme, wrong_ca, suite=SUITES[0]):
    cert, key = identity
    run(armor, "verify", "-CAfile", issuer, "-name", "localhost", cert, expect=("OK",))
    key_name = "ML-DSA-" + scheme[-2:] if scheme in SCHEMES else "Ed25519"
    run(armor, "x509", "-in", cert, "-text", "-noout", expect=(key_name,))
    addr, log = address(), work / "openssl.log"
    with process(log, ssl, "s_server", "-accept", addr, "-tls1_3", "-groups", GROUP,
                 "-cert", cert, "-key", key, "-ciphersuites", suite, "-www") as server:
        until(server, log, b"ACCEPT")

        def connect(group=GROUP, strict=True, ca=issuer, name="localhost", reject=False):
            markers = (f"Peer signature: {scheme}", f"Group     : {GROUP} (0x11ec)",
                       f"Cipher    : {suite}", "Verify return code: 0 (ok)")
            return run(armor, "s_client", "-connect", addr, "-servername", name, "-CAfile", ca,
                       "-groups", group, "-brief", *(["-require-mldsa"] if strict else []),
                       reject=reject, expect=() if reject else markers)

        connect(strict=scheme in SCHEMES)
        if scheme == "ed25519":
            connect(reject=True)
            print("PASS strict client rejects classical proof")
        elif scheme == "mldsa65" and suite == SUITES[0]:
            connect(group="X25519", reject=True)
            wrong_root = connect(ca=wrong_ca, reject=True)
            check("UnknownCa" in wrong_root, "wrong root should fail chain validation", wrong_root)
            connect(name="other.invalid", reject=True)
            connect(strict=False, reject=True)
            print("PASS disjoint groups, wrong CA, wrong hostname and default-off verification")
    print(f"PASS Armor client, verify and certificate inspection, {scheme} via {issuer.name}, {suite}")


def test_server(armor, ssl, work, identity, ca, client=None, scheme=None, suite=SUITES[0]):
    addr, server_log, client_log = address(), work / "armor.log", work / "client.log"
    request = ["-request-client-cert", "-allow-mldsa-client-cert"] if client else []
    creds = ["-cert", client[0], "-key", client[1]] if client else []
    with process(server_log, armor, "s_server", "-accept", addr, "-cert", identity[0],
                 "-key", identity[1], "-groups", GROUP, "-naccept", "1", *request) as server:
        until(server, server_log, b"ACCEPT ")
        with process(client_log, ssl, "s_client", "-connect", addr, "-servername", "localhost",
                     "-CAfile", ca, "-verify_return_error", "-verify_hostname", "localhost",
                     "-groups", GROUP, "-tls1_3", "-ciphersuites", suite, "-brief", *creds, interactive=True) as peer:
            # Hold stdin open until the echo arrives. EOF makes s_client close immediately.
            peer.stdin.write(ECHO)
            peer.stdin.flush()
            until(peer, client_log, ECHO)
            peer.stdin.close()
            check(peer.wait(timeout=8) == 0, "OpenSSL client failed", client_log.read_text())
        check(server.wait(timeout=8) == 0, "Armor server failed", server_log.read_text())
    summary = server_log.read_text()
    check(f"DONE echoed {len(ECHO)} bytes" in summary and GROUP in summary and suite in summary,
          "missing hybrid echo or wrong suite", summary)
    check("Verification: OK" in client_log.read_text(), "peer validation failed", client_log.read_text())
    if scheme:
        check(f"Client proof: {scheme}" in summary, f"missing {scheme} proof", summary)
    else:
        check("Client proof:" not in summary, "unexpected client proof", summary)
    print(f"PASS Armor hybrid server echo, client proof {scheme or 'none'}, {suite}")


def report_sizes(ssl, work, issuers):
    """Measure DER and calculate the two uncompressed handshake messages."""
    print("issuer,leaf,leaf_der,signature,certificate_plus_certificateverify")
    for issuer in issuers:
        for name, size in (("ED25519", 64), ("ML-DSA-44", 2420),
                           ("ML-DSA-65", 3309), ("ML-DSA-87", 4627)):
            cert, _ = leaf(ssl, work, name, issuer)
            length = len(PEM_cert_to_DER_cert(cert.read_text(encoding="ascii")))
            # One leaf, empty context, no extensions. Includes both handshake headers.
            print(f"{issuer[0].name},{name},{length},{size},{21 + length + size}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--sizes", action="store_true", help="also report one-leaf certificate flight sizes")
    args = parser.parse_args()
    armor, ssl = args.armor.resolve(), args.openssl
    print(run(ssl, "version").strip())
    run(ssl, "list", "-tls-signature-algorithms", expect=SCHEMES)
    run(ssl, "list", "-all-tls-groups", expect=(GROUP,))
    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-pq-interop-", dir=cache) as temp:
        work = Path(temp)
        classical = authority(ssl, work, "ED25519")
        pq = authority(ssl, work, "ML-DSA-65")
        ordinary = leaf(ssl, work, "ED25519", classical)
        for scheme in SCHEMES:
            alg = "ML-DSA-" + scheme[-2:]
            identity = leaf(ssl, work, alg, pq)
            client = leaf(ssl, work, alg, pq, client=True)
            for suite in SUITES:
                test_client(armor, ssl, work, identity, pq[0], scheme, classical[0], suite)
                test_server(armor, ssl, work, ordinary, classical[0], client, scheme, suite)
        mixed = leaf(ssl, work, "ML-DSA-65", classical)
        test_client(armor, ssl, work, mixed, classical[0], "mldsa65", pq[0])
        test_client(armor, ssl, work, ordinary, classical[0], "ed25519", pq[0])
        test_server(armor, ssl, work, ordinary, classical[0])
        if args.sizes:
            report_sizes(ssl, work, (classical, pq))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor PQ TLS interop: {exc}")
