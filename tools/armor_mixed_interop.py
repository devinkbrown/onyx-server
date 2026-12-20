#!/usr/bin/env python3
"""Check mixed server credentials on a single experimental Armor listener.

Use --server with the v2 server, --armor with the regular client, and --go
with Go 1.27.5. All traffic stays on loopback. Seed-only keys are temporary
and enter the server on stdin. No signature is requested outside TLS.
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

import armor_go_pq_interop as go_peer
import armor_mldsa_client_interop as trace
import armor_mldsa_issuer_interop as issuer
import armor_mldsa_server_interop as server
import armor_mldsa_sign_interop as pki
import armor_pq_interop as pq

ED = "ed25519"
EC = "ecdsa_secp256r1_sha256"
SCHEMES = {**pq.SIGNATURE_IDS, EC: 0x0403}
check = pq.check


@dataclass(frozen=True, repr=False)
class Identity:
    scheme: str
    ca: dict[str, Path]
    leaf: Path
    key: bytes


def identity(ssl: str, work: Path, ca: dict[str, Path], scheme: str, label: str) -> Identity:
    if scheme == ED:
        path = work / f"{label}.pk8.der"
        pki.command(ssl, "genpkey", "-algorithm", ED, "-outform", "DER", "-out", path)
        encoded = path.read_bytes()
        check(len(encoded) == 48 and encoded[:16] == bytes.fromhex("302e020100300506032b657004220420"),
              "unexpected Ed25519 PrivateKeyInfo")
        key = {"path": path, "encoded": encoded}
    else:
        key = pki.generate_seed_only_key(ssl, work, scheme, label)
    leaf = pki.issue_leaf(ssl, work, ca, key, label, "server", san="localhost")
    pki.command(ssl, "verify", "-CAfile", ca["cert"], "-purpose", "sslserver",
                "-verify_hostname", "localhost", leaf["pem"])
    return Identity(scheme, ca, leaf["der"], key["encoded"])


def check_offers(raw: bytes, algorithms: str, hrr: bool) -> None:
    hellos = trace.handshake_blocks(raw, b">>>", b"ClientHello")
    check(len(hellos) == 1 + int(hrr), "unexpected ClientHello count")
    requested = tuple(SCHEMES[name] for name in algorithms.split(":"))
    for hello in hellos:
        extensions = trace.parse_client_hello_extensions(trace.handshake_body(hello, 1))
        check(13 in extensions, "missing proof list")
        proofs = tuple(trace.parse_signature_scheme_list(extensions[13]))
        certs = tuple(trace.parse_signature_scheme_list(extensions.get(50, extensions[13])))
        check(proofs == requested and certs == requested, "unexpected proof or certificate offer",
              repr((requested, proofs, certs)))


@contextlib.contextmanager
def listener(executable: Path, work: Path, primary: Identity, classical: Identity,
             policy: str, count: int, *, successor: Identity | None = None,
             withdraw: bool = False):
    # Adapt the existing peer launcher without ever placing a seed in argv.
    wrapper = work / "mixed.sh"
    extra = ("--mixed", policy, str(classical.ca["der"]), str(classical.leaf), str(count))
    wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(str(executable))} "$@" {shlex.join(extra)}\n')
    wrapper.chmod(0o700)
    log = work / "mixed.log"
    action = "renew" if successor else "withdraw" if withdraw else "stable"
    seeds = primary.key + (successor.key if successor else b"") + classical.key
    with server.server_process(wrapper, primary.scheme, action, primary.ca["der"],
                               primary.leaf, seeds, log, successor.leaf if successor else None) as pair:
        yield pair[0], pair[1], log


def echo(ssl: str, work: Path, addr: str, chosen: Identity, algorithms: str,
         hrr: bool, suite: str, generation: str = "A") -> str:
    log = work / "client.log"
    issuer.openssl_echo_with_sigalgs(ssl, addr, chosen.ca["cert"], suite, hrr, chosen.leaf,
                                     chosen.scheme, log, algorithms)
    raw = log.read_bytes()
    check_offers(raw, algorithms, hrr)
    proofs = trace.handshake_blocks(raw, b"<<<", b"CertificateVerify")
    check(len(proofs) == 1, "expected exactly one server proof")
    body = trace.handshake_body(proofs[0], 15)
    check(len(body) > 4 and int.from_bytes(body[:2], "big") == SCHEMES[chosen.scheme]
          and int.from_bytes(body[2:4], "big") == len(body) - 4, "wrong wire proof")
    return server.pass_line(chosen.scheme, hrr, generation, len(server.ECHO))


def successes(args, work, primary, classical, successor):
    # PQ uses a P-256 issuer. The Ed25519 leaf has an Ed25519 issuer.
    # The first two peer orders deliberately disagree with local preference.
    name = primary.scheme
    both = f"{ED}:{name}:{EC}"
    reversed_both = f"{name}:{EC}:{ED}"
    pq_only = f"{name}:{EC}"
    cases = {
        "prefer-pq": [(both, primary), (ED, classical), (f"{name}:{ED}", classical),
                      (pq_only, primary), (reversed_both, primary)],
        "prefer-ed": [(reversed_both, classical), (pq_only, primary), (both, classical)],
        "require-pq": [(both, primary)],
        "require-ed": [(reversed_both, classical)],
    }
    total = 0
    for policy, choices in cases.items():
        with listener(args.server, work, primary, classical, policy, len(choices) * 2) as (proc, addr, log):
            expected = []
            for index, (offered, wanted) in enumerate(choices):
                for retry in (False, True):
                    suite = server.SUITES[(index + int(retry)) % len(server.SUITES)]
                    expected.append(echo(args.openssl, work, addr, wanted, offered, retry, suite))
            server.server_result(proc, log, tuple(expected))
            total += len(expected)

    with listener(args.server, work, primary, classical, "prefer-pq", 2,
                  successor=successor) as (proc, addr, log):
        initial = echo(args.openssl, work, addr, primary, both, True, server.SUITES[1])
        renewed = echo(args.openssl, work, addr, successor, both, False, server.SUITES[1], "B")
        server.server_result(proc, log, (initial, renewed))
    return total + 2


def other_issuers(args, work, ec_ca, ed_ca, ed_under_ed):
    # Swap the two issuers. With both proofs offered and P-256 omitted,
    # prefer-ed now has to choose ML-DSA, even if Ed25519 is listed first.
    primary = identity(args.openssl, work, ed_ca, "mldsa65", "reversed-pq")
    classical = identity(args.openssl, work, ec_ca, ED, "reversed-ed")
    both = f"{ED}:mldsa65"
    with listener(args.server, work, primary, classical, "prefer-ed", 4) as (proc, addr, log):
        expected = []
        for retry in (False, True):
            expected.append(echo(args.openssl, work, addr, primary, both, retry, server.SUITES[0]))
            expected.append(echo(args.openssl, work, addr, classical, f"{both}:{EC}",
                                 retry, server.SUITES[1]))
        server.server_result(proc, log, tuple(expected))
    # A common CA is valid for the plain listener. Even with the same
    # issuer on both leaves, the client must see the chosen proof and key.
    with listener(args.server, work, primary, ed_under_ed, "prefer-pq", 2) as (proc, addr, log):
        pq_line = echo(args.openssl, work, addr, primary, both, True, server.SUITES[1])
        ed_line = echo(args.openssl, work, addr, ed_under_ed, ED, False, server.SUITES[0])
        server.server_result(proc, log, (pq_line, ed_line))
    return len(expected) + 2


def refusals(args, work, primary, classical):
    name = primary.scheme
    both = f"{ED}:{name}:{EC}"
    cases = [
        ("require-pq", ED, "NoCommonSignatureAlgorithms"),
        ("require-ed", f"{name}:{EC}", "NoCommonSignatureAlgorithms"),
        ("prefer-pq", EC, "NoCommonSignatureAlgorithms"),
        ("require-pq", f"{name}:{ED}", "NoCompatibleCertificate"),
        ("prefer-pq", both, "WithdrawnCredential"),
    ]
    for policy, offered, error in cases:
        retry = error == "WithdrawnCredential"
        with listener(args.server, work, primary, classical, policy, 1, withdraw=retry) as (proc, addr, log):
            args_ssl = server.openssl_client_args(args.openssl, addr, primary.ca["cert"], server.SUITES[0], retry)
            peer_log = work / "refused.log"
            with pq.process(peer_log, *args_ssl, "-sigalgs", offered) as peer:
                check(peer.wait(timeout=15) != 0, "OpenSSL unexpectedly accepted a refused identity")
            server.server_result(proc, log, (f"armor_mldsa_server: {error}",), 1)
            raw = peer_log.read_bytes()
            check_offers(raw, offered, retry)
            if retry:
                server.check_openssl_hrr_failure(raw, "withdrawal did not follow the retry")
            for message in (b"Certificate", b"CertificateVerify"):
                check(not trace.handshake_blocks(raw, b"<<<", message),
                      "refused identity reached the peer")
    return len(cases)


def independent_clients(args, work, primary, classical, go):
    # Go trusts only the expected issuer. The next connection to the
    # same listener uses the regular Armor client's classical offer.
    for policy, selected in (("prefer-pq", primary), ("prefer-ed", classical)):
        with listener(args.server, work, primary, classical, policy, 2) as (proc, addr, log):
            peer_log = work / "go.log"
            with pq.process(peer_log, str(go), "client", addr, str(selected.ca["cert"]), "decline") as peer:
                check(peer.wait(timeout=20) == 0, "Go client rejected mixed server",
                      peer_log.read_text(errors="replace"))
            go_peer.check_go_state(go_peer.read_peer_report(peer_log), expected_hrr=False,
                                   local_cert_count=0, peer_cert_count=1,
                                   verified_chain_count=1, echo_verified=True)
            report = pq.run_json(*server.armor_client_args(
                args.armor, addr, classical.ca["cert"], hrr=True, strict_mldsa=False))
            pq.check_session_json(report, ED, report["cipher"]["name"], alpn="irc",
                                  hello_retry_request=True)
            check(report["certificate"]["issuer_signature_ids"] == [SCHEMES[ED]],
                  "classical issuer did not match")
            server.server_result(proc, log, (server.pass_line(selected.scheme, False, "A", len(server.GO_ECHO)),
                                             server.pass_line(ED, True, "A", 0)))

    with listener(args.server, work, primary, classical, "prefer-pq", 1) as (proc, addr, log):
        report = pq.run_json(*server.armor_client_args(args.armor, addr, primary.ca["cert"]))
        pq.check_session_json(report, primary.scheme, report["cipher"]["name"], alpn="irc")
        check(report["certificate"]["issuer_signature_ids"] == [SCHEMES[EC]],
              "P-256 issuer did not match")
        server.server_result(proc, log, (server.pass_line(primary.scheme, False, "A", 0),))

    # Only the issuer policy changes in the first case. Both leaves now
    # require a forbidden classical issuer, even with an ML-DSA proof.
    for name, strict, expected in (("localhost", True, "NoCompatibleCertificate"),
                                   ("other.invalid", False, "InternalError")):
        with listener(args.server, work, primary, classical, "prefer-pq", 1) as (proc, addr, log):
            server.armor_json_failure(args.armor, addr, primary.ca["cert"], name=name,
                                      strict_issuers=strict, expected=("handshake", "peer_refusal"))
            server.server_result(proc, log, (f"armor_mldsa_server: {expected}",), 1)


def check_startup(args, work, primary, classical):
    # Even an unused credential must validate before a strict listener opens.
    other = pki.command(args.openssl, "genpkey", "-algorithm", ED, "-outform", "DER")
    check(len(other) == 48 and other != classical.key, "missing independent Ed25519 key")
    base = (args.server, primary.scheme, "stable", primary.ca["der"], primary.leaf)
    options = ("--mixed", "require-pq", classical.ca["der"], classical.leaf, "1")
    seeds = primary.key + classical.key
    cases = (
        (options, primary.key + other, "PublicKeyMismatch"),
        (options, seeds[:-1], "InvalidPrivateKeyInfo"),
        (options, seeds + b"\0", "InvalidPrivateKeyInfo"),
        (options, primary.key + b"\0" + classical.key[1:], "InvalidPrivateKeyInfo"),
        (options * 2, seeds, "InvalidArguments"),
        (("--mixed", "unknown") + options[2:], seeds, "InvalidMixedPolicy"),
        (options + ("--crl", work / "missing.crl", "0"), seeds, "InvalidArguments"),
        (options[:-1] + ("0",), seeds, "InvalidMixedCount"),
        (options[:-1] + ("17",), seeds, "InvalidMixedCount"),
    )
    for extra, data, error in cases:
        result = subprocess.run(base + extra, input=data, capture_output=True, timeout=10)
        check(result.returncode == 1 and not result.stdout and
              result.stderr == f"armor_mldsa_server: {error}\n".encode(),
              f"expected startup refusal {error}")
    return len(cases)


def check_retry(executable: Path, primary: Identity, classical: Identity) -> None:
    result = subprocess.run(
        (executable, primary.ca["der"], primary.leaf, classical.ca["der"], classical.leaf),
        input=primary.key + classical.key, capture_output=True, timeout=30,
    )
    check(result.returncode == 0 and result.stdout == b"PASS mixed retry\n" and not result.stderr,
          "in-memory mixed credential retry check failed")
    print("PASS mixed retry control and separate proof and issuer refusals")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("server", "armor", "go"):
        parser.add_argument("--" + tool, type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--retry-check", type=Path, help="additional in-memory retry check executable")
    args = parser.parse_args()
    for tool in ("server", "armor", "go", "retry_check"):
        if getattr(args, tool) is None:
            continue
        path = getattr(args, tool).resolve()
        check(path.is_file() and os.access(path, os.X_OK), f"missing {tool} executable")
        setattr(args, tool, path)
    cache = server.cache_directory()
    go_cache = cache / "rmap-bogo"
    go_cache.mkdir(mode=0o700, exist_ok=True)
    print(*server.version_checks(args.openssl, args.go, go_cache), sep="\n")
    with tempfile.TemporaryDirectory(prefix="armor-mixed-", dir=cache) as tmp:
        work = Path(tmp)
        go = work / "peer"
        go_peer.build_peer(args.go, go, go_peer.go_env(go_cache))
        ec_ca = issuer.p256_ca(args.openssl, work)
        ed_ca = pki.create_ca(args.openssl, work, "classical-ca", "/CN=Armor test Ed25519 CA")
        classical = identity(args.openssl, work, ed_ca, ED, "classical")
        positive = negative = startup = 0
        for scheme in issuer.SCHEMES:
            primary = identity(args.openssl, work, ec_ca, scheme, scheme + "-a")
            successor = identity(args.openssl, work, ec_ca, scheme, scheme + "-b")
            if scheme == "mldsa65":
                startup = check_startup(args, work, primary, classical)
                if args.retry_check is not None:
                    check_retry(args.retry_check, primary, classical)
            positive += successes(args, work, primary, classical, successor)
            negative += refusals(args, work, primary, classical)
            independent_clients(args, work, primary, classical, go)
            print(f"PASS mixed {scheme} and Ed25519, both preferences, strict modes and retry lifecycle")
        positive += other_issuers(args, work, ec_ca, ed_ca, classical)
        check((positive, negative, startup) == (72, 15, 9), "unexpected acceptance counts")
        print("PASS 72 OpenSSL echoes, 15 OpenSSL refusals, 6 Go echoes, "
              "9 regular Armor verifications, 6 regular Armor refusals, 9 startup refusals")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL mixed TLS acceptance: {exc}")
