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
import json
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
SIGNATURE_IDS = {"mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906, "ed25519": 0x0807}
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


def check_diagnostic(result, exit_code=1, expected=None):
    check(result.returncode == exit_code and not result.stdout and result.stderr.count("\n") == 1
          and result.stderr.endswith("\n"), "bad failure status or streams", result.stderr)
    value = json.loads(result.stderr)
    check(value.get("schema_version") == 1 and value.get("status") == "error"
          and value.get("stage") in ("configuration", "input", "connect", "handshake", "verification", "report")
          and value.get("class") in ("invalid_input", "resource", "transport", "peer_refusal", "protocol",
                                     "trust", "identity", "policy", "ech", "output", "internal"),
          "bad diagnostic schema", result.stderr)
    check(all(private not in result.stderr for private in ("localhost", ".invalid", ".pem", "127.0.0.1:", "/")),
          "private value in diagnostic")
    if expected:
        check((value["stage"], value["class"]) == expected, "wrong failure classification", result.stderr)
    return value


def run_json(*args, reject=False, expected=None, exit_code=1):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30, text=True)
    output = result.stdout + result.stderr
    if reject:
        return check_diagnostic(result, exit_code, expected)
    check(result.returncode == 0, f"exit {result.returncode} from {args}", output)
    check(result.stdout.endswith("\n") and result.stdout.count("\n") == 1,
          f"expected one JSON line from {args}", result.stdout)
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from {args}: {exc}\n{result.stdout[-3000:]}") from exc
    check(type(value) is dict and json.dumps(value, separators=(",", ":")) + "\n" == result.stdout,
          f"expected compact JSON object from {args}", result.stdout)
    return value


def check_session_json(
    value,
    scheme,
    suite,
    group=GROUP,
    group_id=0x11EC,
    *,
    alpn=None,
    ech_accepted=None,
    hello_retry_request=False,
    presented_count=1,
):
    check((value.get("schema_version"), value.get("protocol"), value.get("proof_source")) ==
          (1, "TLSv1.3", "x509"), "unexpected s_client JSON schema/proof", repr(value))
    for field, name, registry_id in (("cipher", suite, 0x1301 + SUITES.index(suite)),
                                     ("group", group, group_id),
                                     ("peer_signature", scheme, SIGNATURE_IDS[scheme])):
        entry = value.get(field)
        check(isinstance(entry, dict) and (entry.get("name"), entry.get("id")) == (name, registry_id),
              f"unexpected JSON {field}", repr(entry))
    certificate = value.get("certificate")
    check(type(certificate) is dict and type(certificate.get("presented_count")) is int and
          certificate["presented_count"] == presented_count and type(certificate.get("leaf_not_after_unix")) is int and
          certificate["leaf_not_after_unix"] > 0 and certificate.get("ocsp_stapled") is False and
          certificate.get("backend") == "native",
          "unexpected JSON certificate summary", repr(certificate))
    check("alpn" in value and value["alpn"] == alpn and "ech_accepted" in value and
          value["ech_accepted"] is ech_accepted and value.get("hello_retry_request") is hello_retry_request and
          value.get("resumed") is False, "unexpected JSON ALPN, ECH or handshake flags", repr(value))


def test_ciphers_json(armor):
    value = run_json(armor, "ciphers", "-json")
    check(value.get("schema_version") == 1, "unexpected ciphers JSON schema version", repr(value))
    expected = {
        "tls13_suites": ((0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"),
                         (0x1303, "TLS_CHACHA20_POLY1305_SHA256")),
        "tls13_groups": ((0x11EC, "X25519MLKEM768"), (0x001D, "X25519"), (0x0017, "secp256r1")),
        "default_signature_schemes": ((0x0804, "rsa_pss_rsae_sha256"), (0x0403, "ecdsa_secp256r1_sha256"),
                                       (0x0503, "ecdsa_secp384r1_sha384"), (0x0807, "ed25519"), (0x0401, "rsa_pkcs1_sha256")),
        "mldsa_verification_schemes": ((0x0905, "mldsa65"), (0x0904, "mldsa44"), (0x0906, "mldsa87")),
    }
    for field, entries in expected.items():
        values = value.get(field)
        check(type(values) is list and all(type(item) is dict and {"id", "name"} <= item.keys()
              and type(item.get("id")) is int and type(item.get("name")) is str for item in values) and
              [(item["id"], item["name"]) for item in values] == list(entries),
              f"invalid ciphers JSON array {field}", repr(values))
    tls12 = value.get("tls12_suites")
    check(type(tls12) is list and len(tls12) == 6 and
          all(type(item) is dict and {"id", "name"} <= item.keys() and
              type(item.get("id")) is int and type(item.get("name")) is str for item in tls12) and
          all(item["name"].startswith("TLS_ECDHE_") and item["name"].isupper() for item in tls12) and
          [item["id"] for item in tls12] == sorted({item["id"] for item in tls12}),
          "invalid TLS 1.2 ciphers JSON array", repr(tls12))
    print("PASS Armor cipher policy JSON")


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

        def connect(group=GROUP, strict=True, ca=issuer, name="localhost", reject=False, expected=None):
            args = (armor, "s_client", "-connect", addr, "-servername", name, "-CAfile", ca,
                    "-groups", group, *(["-require-mldsa"] if strict else []))
            markers = (f"Peer signature: {scheme}", f"Group     : {GROUP} (0x11ec)",
                       f"Cipher    : {suite}", "Verify return code: 0 (ok)")
            text = run(*args, "-brief", reject=reject, expect=() if reject else markers)
            session = run_json(*args, "-json", reject=reject, expected=expected)
            if not reject:
                check_session_json(session, scheme, suite)
                issuer_id = 0x0905 if "ML-DSA" in issuer.name else 0x0807
                check(session["certificate"].get("issuer_signature_ids") == [issuer_id],
                      "wrong issuer observation", repr(session))
                # Tolerate additive fields in future v1 reports, including nested ones.
                check_session_json({**session, "future": True, "cipher": {**session["cipher"], "future": 1}},
                                   scheme, suite)
                if suite == SUITES[0]:
                    issuer_report = run_json(*args, "-json", "-require-mldsa-issuers", reject=issuer_id == 0x0807)
                    if issuer_id == 0x0905:
                        check_session_json(issuer_report, scheme, suite)
                    else:
                        check(issuer_report["class"] in ("peer_refusal", "policy"), "wrong issuer failure",
                              repr(issuer_report))
            return text

        connect(strict=scheme in SCHEMES)
        if scheme == "ed25519" and Path("/dev/full").exists():
            with open("/dev/full", "wb") as full:
                failed = subprocess.run((armor, "s_client", "-connect", addr, "-servername", "localhost",
                                         "-CAfile", issuer, "-json"), stdin=subprocess.DEVNULL,
                                        stdout=full, stderr=subprocess.PIPE, timeout=15, text=True)
                check_diagnostic(failed, expected=("report", "output"))
        if scheme == "ed25519":
            connect(reject=True)
            print("PASS strict client rejects classical proof")
        elif scheme == "mldsa65" and suite == SUITES[0]:
            connect(group="X25519", reject=True)
            wrong_root = connect(ca=wrong_ca, reject=True, expected=("verification", "trust"))
            check("UnknownCa" in wrong_root, "wrong root should fail chain validation", wrong_root)
            connect(name="other.invalid", reject=True, expected=("verification", "identity"))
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


def test_session_reports(armor, ssl, work):
    """Check the actual proof source, independently of the ECH offer."""
    cert, key, ech, ek, dc, dk = (work / name for name in
                                 ("leaf.pem", "leaf.key", "ech.bin", "ech.key", "dc.bin", "dc.key"))
    run(ssl, "req", "-x509", "-newkey", "ed25519", "-noenc", "-out", cert, "-keyout", key,
        "-subj", "/CN=localhost", "-days", "2", "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature", "-addext", "subjectAltName=DNS:localhost,DNS:cover.example",
        "-addext", "1.3.6.1.4.1.44363.44=DER:05:00")  # DelegationUsage
    run(armor, "ech-gen", "-public-name", "cover.example", "-config-out", ech, "-key-out", ek)
    run(armor, "dc", "mint", "-cert", cert, "-key", key, "-out", dc, "-dc-key-out", dk,
        "-valid", "1h", "-dc-alg", "ecdsa-p256")
    addr, log = address(), work / "session.log"
    with process(log, armor, "s_server", "-accept", addr, "-cert", cert, "-key", key, "-alpn", "irc",
                 "-dc", dc, "-dc-key", dk, "-ech-config", ech, "-ech-key", ek, "-naccept", "5") as server:
        until(server, log, b"ACCEPT ")
        args = (armor, "s_client", "-connect", addr, "-servername", "localhost", "-CAfile", cert,
                "-groups", GROUP, "-json")
        for flags in ([], ["-dc"], ["-ech", ech], ["-ech", ech, "-dc"]):
            report = run_json(*args, "-alpn", "irc", *flags)
            source, signature = (("delegated_credential", "ecdsa_secp256r1_sha256") if "-dc" in flags
                                 else ("x509", "ed25519"))
            check(report["proof_source"] == source and report["peer_signature"]["name"] == signature
                  and report["ech_accepted"] is (True if "-ech" in flags else None)
                  and report["alpn"] == "irc" and report["group"]["name"] == GROUP,
                  f"unexpected session for {flags}", repr(report))
        run_json(*args, "-alpn", "h2", reject=True, expected=("handshake", "peer_refusal"))
        check(server.wait(timeout=8) == 0 and "NoApplicationProtocol" in log.read_text(),
              "expected disjoint ALPN rejection", log.read_text())
    print("PASS Armor JSON reports ECH and delegated credentials independently and rejects disjoint ALPN")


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
    test_ciphers_json(armor)
    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-pq-interop-", dir=cache) as temp:
        work = Path(temp)
        run_json(armor, "s_client", "-json", "-connect", address(), "-CAfile", work / "absent.pem",
                 reject=True, expected=("input", "invalid_input"))
        run_json(armor, "s_client", "-json", "-initial-shares", "2", "-groups", GROUP,
                 reject=True, exit_code=2, expected=("configuration", "invalid_input"))
        classical = authority(ssl, work, "ED25519")
        pq = authority(ssl, work, "ML-DSA-65")
        ordinary = leaf(ssl, work, "ED25519", classical)
        run_json(armor, "s_client", "-json", "-connect", address(), "-CAfile", classical[0],
                 reject=True, expected=("connect", "transport"))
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
        test_client(armor, ssl, work, leaf(ssl, work, "ED25519", pq), pq[0], "ed25519", classical[0])
        test_server(armor, ssl, work, ordinary, classical[0])
        test_session_reports(armor, ssl, work)
        if args.sizes:
            report_sizes(ssl, work, (classical, pq))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor PQ TLS interop: {exc}")
