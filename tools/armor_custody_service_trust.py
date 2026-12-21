#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify same-subject issuer rollover on both sides of the trust transition.

Both disposable issuers have the same subject but different keys. Each
supervised signer admits eight fresh loopback workers. Separate proof
delivery from the client accepting its configured trust anchors.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile

import armor_custody_interop as custody
import armor_custody_service as service
import armor_mixed_interop as mixed
import armor_mldsa_client_interop as client
import armor_mldsa_server_interop as peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_authority as authority
import armor_pq_interop as pq

require = custody.require
LEAF_SCHEME = "mldsa65"
VERIFY_ERROR = re.compile(rb"verify error:num=(\d+):")
ALERT = re.compile(rb"^>>> .*Alert \[length [0-9a-fA-F]+\], (.+?)\s*$", re.MULTILINE)


def provision(openssl: str, work: Path, issuer: str, label: str):
    """Issue exactly one leaf per authority, with a distinct expiry for Armor JSON."""
    ca = authority.create_ca(openssl, work, issuer, "rollover")
    if label == "B":
        config = ca["config"].read_text(encoding="ascii")
        require(config.count("default_days = 3\n") == 1, "unexpected issuer validity setting")
        ca["config"].write_text(config.replace("default_days = 3\n", "default_days = 4\n"),
                                encoding="ascii")
    pair = authority.issue_identity(openssl, work, ca, LEAF_SCHEME, "server", "service")
    pair["key"]["path"].unlink()
    source = authority.signed_crl(openssl, work, ca, "initial")
    ca["key"].unlink()
    identity = mixed.Identity(LEAF_SCHEME, ca, pair["leaf"]["der"], pair["key"]["encoded"])
    end = mldsa.command(openssl, "x509", "-inform", "DER", "-in", identity.leaf,
                        "-noout", "-enddate").decode("ascii").strip()
    require(end.startswith("notAfter="), "missing certificate expiration")
    return identity, source, ssl.cert_time_to_seconds(end.removeprefix("notAfter="))


def check_pair(openssl: str, first, second) -> None:
    require(first["der"].read_bytes() != second["der"].read_bytes(),
            "issuer certificates were not DER-distinct")
    subjects = [mldsa.command(openssl, "x509", "-in", ca["cert"], "-noout",
                             "-nameopt", "RFC2253", "-subject") for ca in (first, second)]
    keys = [mldsa.command(openssl, "x509", "-in", ca["cert"], "-pubkey", "-noout")
            for ca in (first, second)]
    require(subjects[0].startswith(b"subject=") and subjects[0] == subjects[1],
            "issuer subjects were not identical")
    require(keys[0].startswith(b"-----BEGIN PUBLIC KEY-----") and keys[0] != keys[1],
            "issuer public keys were not distinct")


def bundle(path: Path, certs) -> Path:
    path.write_bytes(b"".join(c.read_bytes().rstrip(b"\n") + b"\n" for c in certs))
    return path


def openssl_peer(args, identity, info, cafile: Path, expected_anchor: int | None) -> None:
    _, worker, address, listening = info
    suite = peer.SUITES[1]
    argv = peer.openssl_client_args(args.openssl, address, cafile, suite, False)
    run = subprocess.run(
        (*argv, "-no-CApath", "-no-CAstore", "-ign_eof"), input=peer.ECHO,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
    )
    # Keep diagnostics separate from the hex trace of the received leaf.
    out = run.stdout + run.stderr
    if expected_anchor is not None:
        require(run.returncode == 0, "trusted issuer did not complete the OpenSSL echo")
        peer.check_open_ssl_session(out, identity.leaf, identity.scheme, suite, False, peer.ECHO)
        require(len([line for line in out.splitlines() if line.startswith(b"<<< ")
                     and b"Alert" in line and b"close_notify" in line]) == 1,
                "OpenSSL client did not receive authenticated shutdown")
        receipt = peer.pass_line(identity.scheme, False, "A", len(peer.ECHO))
        service.check_worker(worker, listening, status=0, receipt=(receipt + "\n").encode("ascii"))
        return

    require(run.returncode == 1 and b"Verification: OK" not in out and peer.ECHO not in out,
            "wrong issuer did not stop the OpenSSL connection")
    require(VERIFY_ERROR.findall(out) == [b"20"], "refusal was not exactly verify error 20")
    require(ALERT.findall(out) == [b"fatal unknown_ca"], "missing outgoing unknown_ca")
    blocks = client.handshake_blocks(out, b"<<<", b"Certificate")
    require(len(blocks) == 1, "refused client did not receive exactly one Certificate")
    message = blocks[0]
    require(message[:1] == b"\x0b" and int.from_bytes(message[1:4], "big") == len(message) - 4,
            "invalid Certificate handshake header")
    require(client.certificate_from_tls13_body(message[4:]) == [identity.leaf.read_bytes()],
            "refused client did not receive the expected leaf")
    require(not client.handshake_blocks(out, b">>>", b"Finished"), "refused client sent Finished")
    # This worker reports BadRecord on OpenSSL's abort during certificate
    # verification. Only the client's actual trace identifies the refusal.
    service.check_worker(worker, listening, status=1, errors=(b"armor_custody_server: BadRecord\n",))


def armor_peer(args, identity, issuer: str, info, cafile: Path,
               expected_anchor: int | None, expires: int) -> None:
    _, worker, address, listening = info
    command = peer.armor_client_args(args.armor, address, cafile, hrr=True, strict_issuers=True)
    if expected_anchor is None:
        pq.run_json(*command, reject=True, expected=("verification", "trust"))
        service.check_worker(worker, listening, status=1, errors=(b"armor_custody_server: TlsAlert\n",))
        return

    report = pq.run_json(*command)
    suite = report["cipher"]["name"]
    require(suite in peer.SUITES, "unexpected Armor cipher suite")
    pq.check_session_json(report, identity.scheme, suite, peer.GROUP, peer.GROUP_ID,
                          alpn="irc", ech_accepted=None, hello_retry_request=True)
    certificate = report["certificate"]
    anchor = certificate.get("trust_anchor_index")
    path = certificate.get("path_entry_indices")
    require(certificate["leaf_not_after_unix"] == expires and
            type(anchor) is int and anchor == expected_anchor and path == [0] and
            type(path[0]) is int and certificate["issuer_signature_ids"] == [pq.SIGNATURE_IDS[issuer]],
            "Armor used the wrong certificate path, issuer or trust anchor")
    receipt = peer.pass_line(identity.scheme, True, "A", 0)
    service.check_worker(worker, listening, status=0, receipt=(receipt + "\n").encode("ascii"))


def serve(args, work: Path, issuer: str, label: str, other: str, sides) -> None:
    identity, source, expires = sides[label]
    certs = {name: sides[name][0].ca["cert"] for name in sides}
    orders = (other, label, "AB", "BA")
    state = custody.state_directory(work, f"state-{label}")
    count = 2 * len(orders)
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(args, identity, state, source, count))
        original = custody.record_bytes(state)
        for order in orders:
            cafile = (certs[order] if len(order) == 1
                      else bundle(work / f"bundle-{label}-{order}.pem", [certs[x] for x in order]))
            expected = order.index(label) if label in order else None
            for openssl in (True, False):
                info = service.start_worker(stack, args, signer, identity)
                if openssl:
                    openssl_peer(args, identity, info, cafile, expected)
                else:
                    armor_peer(args, identity, issuer, info, cafile, expected, expires)
                require(signer.result() == (info[0], service.SIGNED),
                        "signer did not release a proof for this worker")
        require(signer.finish(failed=False) == {n: service.SIGNED for n in range(1, count + 1)},
                "signer result set was not exact")
    require(custody.record_bytes(state) == original, "client trust change altered issuer history")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    sides = {}
    for label in ("A", "B"):
        directory = work / label.lower()
        directory.mkdir(mode=0o700)
        sides[label] = provision(args.openssl, directory, issuer, label)
    check_pair(args.openssl, sides["A"][0].ca, sides["B"][0].ca)
    require(sides["A"][2] < sides["B"][2], "issuer leaves are indistinguishable by expiry")
    serve(args, work, issuer, "A", "B", sides)
    serve(args, work, issuer, "B", "A", sides)
    print(f"PASS issuer={issuer} signed=16 openssl_echoes=6 armor_retries=6 "
          "openssl_unknown_ca=2 armor_trust_refusals=2 bundle_orders=2", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(prefix="custody-trust-", dir=custody.cache_directory()) as tmp:
        for issuer in peer.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody trust transition ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
