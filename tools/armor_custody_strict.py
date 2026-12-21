#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check two-process server proofs issued and revoked by disposable ML-DSA CAs.

Use only a local test build. The trusted launcher provisions both processes
and supplies a fresh private socketpair for every connection. No private key
file remains in the fixture when either process starts.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import armor_custody_interop as custody
import armor_mixed_interop as mixed
import armor_mldsa_client_interop as trace
import armor_mldsa_crl_interop as crl
import armor_mldsa_server_interop as server
import armor_pq_authority as authority
import armor_pq_interop as pq

require = custody.require
ListSource = tuple[Path, int]


def provision(openssl: str, work: Path, issuer: str):
    ca = authority.create_ca(openssl, work, issuer, "custody")
    identities = {}
    for scheme in server.SCHEMES:
        pair = authority.issue_identity(openssl, work, ca, scheme, "server", f"service-{scheme}")
        identities[scheme] = mixed.Identity(scheme, ca, pair["leaf"]["der"], pair["key"]["encoded"])
        pair["key"]["path"].unlink()
        if scheme == "mldsa65":
            retiring = pair["leaf"]
    original = authority.signed_crl(openssl, work, ca, "first")
    renewed = authority.signed_crl(openssl, work, ca, "second")
    crl.revoke_leaf(openssl, ca, retiring)
    withdrawn = authority.signed_crl(openssl, work, ca, "withdrawn")
    ca["key"].unlink()
    require(original[1] < renewed[1] < withdrawn[1], "issuer CRL numbers did not advance")
    return identities, original, renewed, withdrawn


def pair(args, identity: mixed.Identity, state: Path, source: ListSource,
         bootstrap: bool = False, refresh: ListSource | None = None,
         *, checkpoint: bytes | None = None):
    return custody.custody_pair(
        args.signer, args.server, args.qemu, identity.scheme, identity.ca["der"],
        identity.leaf, identity.leaf, identity.key, source[0], source[1], state,
        bootstrap=bootstrap, refresh=refresh, checkpoint=checkpoint,
    )


def strict_armor(args, addr: str, identity: mixed.Identity, issuer: str, retry: bool):
    report = pq.run_json(*server.armor_client_args(
        args.armor, addr, identity.ca["cert"], hrr=retry, strict_mldsa=True, strict_issuers=True,
    ))
    suite = report.get("cipher", {}).get("name")
    require(suite in server.SUITES, "unrecognized TLS suite")
    pq.check_session_json(report, identity.scheme, suite, server.GROUP, server.GROUP_ID,
                          alpn="irc", ech_accepted=None, hello_retry_request=retry)
    require(report["certificate"].get("issuer_signature_ids") == [pq.SIGNATURE_IDS[issuer]],
            "issuer signature did not match the configured CA")


def accept(args, identity, issuer: str, state: Path, source: ListSource,
           *, bootstrap=False, refresh=None, checkpoint: bytes | None = None,
           peer="armor", retry=True):
    with pair(args, identity, state, source, bootstrap, refresh,
              checkpoint=checkpoint) as (signer, tls):
        addr, line = custody.wait_for_listening(tls)
        if peer == "openssl":
            # Check the exact leaf, offered algorithms, signature codepoint,
            # both hello counts, verified hostname and nonempty IRC echo.
            mixed.echo(args.openssl, state.parent, addr, identity, ":".join(server.SCHEMES),
                       retry, server.SUITES[1])
            echoed = len(server.ECHO)
        else:
            strict_armor(args, addr, identity, issuer, retry)
            echoed = 0
        result = custody.finish_pair(signer, tls, line)
        require(not result[3] and not result[5], "success emitted a diagnostic")
        custody.check_success_receipts(result, scheme=identity.scheme, hrr=retry,
                                       generation="A", echoed=echoed, work=state.parent,
                                       seed_values=(identity.key, identity.key[22:]))
    return custody.record_bytes(state)


def refuse_restart(args, identity, state: Path, source: ListSource, expected: bytes,
                   *, checkpoint: bytes | None = None, bootstrap: bool = False):
    """A stale list or revoked leaf cannot even publish a listening port."""
    with pair(args, identity, state, source, bootstrap=bootstrap,
              checkpoint=checkpoint) as (signer, tls):
        result = custody.finish_pair(signer, tls, b"")
        custody.check_refusal_receipts(result, work=state.parent,
                                       seed_values=(identity.key, identity.key[22:]))
        require(result[:2] == (1, 1), "unexpected startup failure status")
    require(custody.record_bytes(state) == expected, "restart altered issuer history")


def refuse_refresh(args, identity, state: Path, source: ListSource, refresh: ListSource):
    """The gate is after the second ClientHello and before proof release."""
    with pair(args, identity, state, source, refresh=refresh) as (signer, tls):
        addr, line = custody.wait_for_listening(tls)
        client = subprocess.run(
            server.openssl_client_args(args.openssl, addr, identity.ca["cert"], server.SUITES[1], True),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
        )
        require(client.returncode == 1, "OpenSSL did not reject the withdrawn session")
        server.check_openssl_hrr_failure(client.stdout, "")
        for kind in (b"Certificate", b"CertificateVerify", b"Finished"):
            require(not trace.handshake_blocks(client.stdout, b"<<<", kind),
                    "server released a handshake flight after a failed refresh")
        result = custody.finish_pair(signer, tls, line)
        custody.check_refusal_receipts(result, work=state.parent, expected_server_stdout=line,
                                       seed_values=(identity.key, identity.key[22:]))
        require(result[:2] == (1, 1) and result[5] == b"armor_custody_server: InternalError\n",
                "refusal did not occur at the proof boundary")
    return custody.record_bytes(state)


def check_recovery(args, work, issuer, identities, first, second, revoked, baseline):
    retiring = identities["mldsa65"]
    alternate = identities["mldsa44"]
    # Obtain independent expected records using a still-eligible identity.
    reference = custody.state_directory(work, "reference")
    latest = accept(args, alternate, issuer, reference, revoked, bootstrap=True)
    current = accept(args, retiring, issuer, baseline, first, refresh=second, peer="openssl")
    require(current != latest, "expected distinct issuer decisions")
    saved = refuse_refresh(args, retiring, baseline, second, revoked)
    require(saved == latest, "revocation was not durably installed before refusal")
    refuse_restart(args, retiring, baseline, second, latest)
    refuse_restart(args, retiring, baseline, revoked, latest)
    require(accept(args, alternate, issuer, baseline, revoked) == latest,
            "eligible replacement lost the existing issuer decision")

    recovery = custody.state_directory(work, "recovery")
    initial = accept(args, retiring, issuer, recovery, first, bootstrap=True)
    # Keep the minimum unchanged. Only the required refresh can prevent
    # using the same authenticated list after a failed acquisition.
    missing = (work / "unavailable.crl", first[1])
    pending = refuse_refresh(args, retiring, recovery, first, missing)
    require(pending not in (initial, current, latest), "missing refresh did not persist a pending state")
    refuse_restart(args, retiring, recovery, first, pending)
    require(accept(args, retiring, issuer, recovery, second) == current,
            "recovery from pending refresh failed")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    identities, first, second, revoked = provision(args.openssl, work, issuer)
    state = custody.state_directory(work, "state")
    expected = None
    for identity in identities.values():
        for retry in (False, True):
            for peer in ("openssl", "armor"):
                outcome = accept(args, identity, issuer, state, first, bootstrap=expected is None,
                                 peer=peer, retry=retry)
                if expected is None:
                    expected = outcome
                require(outcome == expected, "changing proof or client changed the issuer decision")
    check_recovery(args, work, issuer, identities, first, second, revoked, state)
    print(f"PASS issuer={issuer} strict_handshakes=12 recovery_successes=5 required_refusals=5")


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
    with tempfile.TemporaryDirectory(prefix="custody-strict-", dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)
    print("PASS all three ML-DSA issuers, proofs and CRLs with separated signing")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Helpers can carry private peer output. Never copy it into a receipt.
        print(f"FAIL custody strict acceptance ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
