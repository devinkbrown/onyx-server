#!/usr/bin/env python3
"""Exercise persistent Armor ML-DSA issuer CRL state across local restarts.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_mldsa_state_interop.py \
        --server /path/to/armor_mldsa_server --client /path/to/armor_mldsa_client \
        [--openssl openssl]

All PKI and TLS traffic are disposable and local. This Linux-only harness uses
private state directories under .zig-cache and never prints key material.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_mldsa_client_interop as client_peer
import armor_mldsa_crl_interop as crl_peer
import armor_mldsa_server_interop as server_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
SCHEME = "mldsa65"
SUITE = "TLS_AES_128_GCM_SHA256"
SERVER_ECHO = server_peer.ECHO
STATE_RECORD = "issuer-crl-state"
HRR_RANDOM = crl_peer.HRR_RANDOM


def check(condition: bool, reason: str, detail: str = "") -> None:
    pq.check(condition, reason, detail)


def state_directory(work: Path, name: str) -> Path:
    path = work / name
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def state_wrapper(work: Path, name: str, executable: Path, directory: Path, *, bootstrap: bool) -> Path:
    wrapper = work / f"{name}.sh"
    flag = "--bootstrap-crl-state" if bootstrap else "--crl-state"
    wrapper.write_text(
        "#!/bin/sh\nexec " + shlex.quote(str(executable.resolve())) + " \"$@\" " +
        flag + " " + shlex.quote(str(directory.resolve())) + "\n",
        encoding="ascii",
    )
    wrapper.chmod(0o700)
    return wrapper


def check_state_matches(directory: Path, expected: bytes, label: str) -> None:
    actual = (directory / STATE_RECORD).read_bytes()
    check(actual == expected, f"{label} did not persist the accepted CRL snapshot")


def make_credentials(
    openssl: str,
    work: Path,
) -> tuple[dict[str, Path], dict[str, dict[str, object]]]:
    ca = mldsa.create_ca(
        openssl, work, "state-ed25519-root", "/CN=Onyx Armor ML-DSA State Interop CA", with_ski=True,
    )
    crl_peer.configure_crl_ca(openssl, ca)
    identity: dict[str, dict[str, object]] = {}
    for generation in ("a", "b"):
        for role in ("server", "client"):
            key = mldsa.generate_seed_only_key(openssl, work, SCHEME, f"state-{role}-{generation}")
            leaf = mldsa.issue_leaf(
                openssl, work, ca, key, f"state-{role}-{generation}", role,
                san="localhost" if role == "server" else "client.armor.test",
            )
            if role == "client":
                mldsa.verify_positive_profile(openssl, ca, leaf, role)
            if role == "server":
                check(mldsa.extension_value(openssl, leaf["pem"], "subjectAltName") == "DNS:localhost",
                      "server leaf SAN is not exactly localhost")
                mldsa.command(
                    openssl, "verify", "-CAfile", ca["cert"], "-purpose", "sslserver", leaf["pem"],
                )
            identity[f"{role}_{generation}"] = {"key": key, "leaf": leaf}
    return ca, identity


def peer_server(
    openssl: str,
    work: Path,
) -> tuple[tuple[Path, Path], Path]:
    ca = pq.authority(openssl, work, "ML-DSA-65")
    identity = pq.leaf(openssl, work, "ML-DSA-65", ca)
    mldsa.command(openssl, "verify", "-CAfile", ca[0], "-purpose", "sslserver", identity[0])
    root_der = work / "state-peer-server-root.der"
    mldsa.command(openssl, "x509", "-in", ca[0], "-outform", "DER", "-out", root_der)
    return identity, root_der


def server_echo(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
    crl: tuple[Path, int],
    *,
    name: str,
    hrr: bool,
) -> None:
    key, leaf = identity["key"], identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    log = work / f"{name}.server.log"
    client_log = work / f"{name}.openssl.log"
    with server_peer.server_process(
        executable, SCHEME, "stable", ca["der"], leaf["der"], key["encoded"], log, crl=crl,
    ) as (proc, addr):
        server_peer.openssl_echo(openssl, addr, ca["cert"], SUITE, hrr, leaf["der"], SCHEME, client_log)
        listener = server_peer.server_result(
            proc, log, (server_peer.pass_line(SCHEME, hrr, "A", len(SERVER_ECHO)),),
        )
        check(listener.startswith("LISTENING 127.0.0.1:"), "stateful server listener was not loopback")


def client_echo(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
    peer_identity: tuple[Path, Path],
    peer_root_der: Path,
    crl: tuple[Path, int],
    *,
    name: str,
) -> None:
    key, leaf = identity["key"], identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    log = work / f"{name}.openssl.log"
    addr = pq.address()
    with pq.process(
        log,
        *client_peer.openssl_server_args(
            openssl, addr, peer_identity, ca["cert"], SUITE,
            request_client=True, client_sigalgs=client_peer.CLIENT_SIGALGS_ALL,
        ),
    ) as peer:
        pq.until(peer, log, b"ACCEPT")
        client_peer.client_result(
            executable, SCHEME, addr, 0, peer_root_der, ca["der"], leaf["der"],
            key["encoded"], success=True, crl=crl,
        )
        try:
            status = peer.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL did not finish the stateful client HRR echo") from exc
        check(status == 0, "OpenSSL did not accept the stateful client echo",
              log.read_text(encoding="ascii", errors="replace"))
    trace = log.read_bytes()
    client_peer.check_client_flight(trace, SCHEME, leaf["der"], True)
    check(any(kind == b"\x17" for _, kind in client_peer.inner_content_blocks(trace, b"<<<")),
          "stateful client trace omitted its application-data request")


def client_refresh_failure(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
    peer_identity: tuple[Path, Path],
    peer_root_der: Path,
    clean: tuple[Path, int],
    refresh: tuple[Path, int],
    *,
    expected: str,
    label: str,
) -> None:
    key, leaf = identity["key"], identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    log = work / f"{label}.openssl.log"
    addr = pq.address()
    with pq.process(
        log,
        *client_peer.openssl_server_args(
            openssl, addr, peer_identity, ca["cert"], SUITE,
            request_client=True, client_sigalgs=client_peer.CLIENT_SIGALGS_ALL,
        ),
    ) as peer:
        pq.until(peer, log, b"ACCEPT")
        client_peer.client_result(
            executable, SCHEME, addr, 0, peer_root_der, ca["der"], leaf["der"], key["encoded"],
            success=False, expected_error=expected, crl=clean, refresh_crl=refresh,
        )
        try:
            peer.wait(timeout=15)
        except subprocess.TimeoutExpired:
            peer.terminate()
            peer.wait(timeout=3)
    trace = log.read_bytes()
    hellos = client_peer.handshake_blocks(trace, b"<<<", b"ClientHello")
    server_hellos = client_peer.handshake_blocks(trace, b">>>", b"ServerHello")
    check(len(hellos) == 1 and len(server_hellos) == 1,
          f"{label} did not stop after ClientHello and HRR")
    body = client_peer.handshake_body(server_hellos[0], 2)
    check(len(body) >= 34 and body[2:34] == HRR_RANDOM, f"{label} did not receive TLS 1.3 HRR")
    client_peer.check_no_client_identity_flight(trace, label)
    check(not client_peer.handshake_blocks(trace, b"<<<", b"CertificateVerify"),
          f"{label} emitted client CertificateVerify evidence")


def stale_client(
    executable: Path,
    server_root_der: Path,
    ca: dict[str, Path],
    identity: dict[str, object],
    crl: tuple[Path, int],
    *,
    expected: str,
    label: str,
) -> None:
    key, leaf = identity["key"], identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    crl_peer.client_preconnect_failure(
        executable, SCHEME, server_root_der, ca["der"], leaf, key,
        crl=crl, expected=expected, label=label,
    )


def version_checks(openssl: str, server: Path, client: Path) -> str:
    if sys.platform != "linux":
        raise RuntimeError("persistent CRL state interoperability is Linux-only")
    for label, executable in (("server", server), ("client", client)):
        check(executable.is_file() and os.access(executable, os.X_OK),
              f"Armor ML-DSA {label} executable is unavailable")
    output = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    version = client_peer.parse_openssl_version_token(output)
    check(version in ("3.5.9", "4.1.1"),
          "persistent CRL state interoperability requires OpenSSL 3.5.9 or 4.1.1", output)
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check("X25519MLKEM768" in groups and all(mldsa.SCHEMES[s][0] in algorithms for s in (SCHEME,)),
          "OpenSSL lacks the required hybrid group or ML-DSA-65")
    return output.splitlines()[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="Armor ML-DSA server executable")
    parser.add_argument("--client", required=True, type=Path, help="Armor ML-DSA client executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    server, client = args.server.resolve(), args.client.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        print(version_checks(openssl, server, client))
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-state-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            ca, identities = make_credentials(openssl, work)
            clean_obj = crl_peer.generate_crl(openssl, ca, work, "state-clean", verify_cert=ca["cert"])
            clean = (Path(clean_obj["der"]), int(clean_obj["number"]))
            for role in ("server", "client"):
                leaf = identities[f"{role}_a"]["leaf"]
                assert isinstance(leaf, dict)
                crl_peer.revoke_leaf(openssl, ca, leaf)
            updated_obj = crl_peer.generate_crl(openssl, ca, work, "state-revoked", verify_cert=ca["cert"])
            updated = (Path(updated_obj["der"]), int(updated_obj["number"]))
            check(updated[1] == clean[1] + 1, "revocation CRL number did not advance once")
            crl_identity: dict[str, object] = {}
            for generation in ("a", "b"):
                for role in ("server", "client"):
                    pair = identities[f"{role}_{generation}"]
                    crl_identity[f"key_{role}_{generation}"] = pair["key"]
                    crl_identity[f"{role}_{generation}"] = pair["leaf"]

            peer_identity, peer_root_der = peer_server(openssl, work)
            reference_dir = state_directory(work, "updated-reference-state")
            reference_boot = state_wrapper(work, "updated-reference-bootstrap", server, reference_dir,
                                            bootstrap=True)
            server_echo(reference_boot, openssl, work, ca, identities["server_b"], updated,
                        name="updated-reference-server-hrr", hrr=True)
            updated_reference = (reference_dir / STATE_RECORD).read_bytes()

            shared = state_directory(work, "shared-state")
            server_boot = state_wrapper(work, "server-bootstrap", server, shared, bootstrap=True)
            server_existing = state_wrapper(work, "server-existing", server, shared, bootstrap=False)
            client_existing = state_wrapper(work, "client-existing", client, shared, bootstrap=False)

            server_echo(server_boot, openssl, work, ca, identities["server_a"], clean,
                        name="server-bootstrap-hrr", hrr=True)
            server_echo(server_existing, openssl, work, ca, identities["server_a"], (clean[0], 0),
                        name="server-restart-hrr", hrr=True)
            client_echo(client_existing, openssl, work, ca, identities["client_a"],
                        peer_identity, peer_root_der, (clean[0], 0), name="client-shared-restart-hrr")
            client_echo(client_existing, openssl, work, ca, identities["client_a"],
                        peer_identity, peer_root_der, (clean[0], 0), name="client-second-restart-hrr")

            # A rejected HRR refresh still commits the newly accepted revocation list.
            crl_peer.server_revoke_refresh_case(
                server_existing, openssl, work, ca, SCHEME, crl_identity, clean, updated,
            )
            check_state_matches(shared, updated_reference, "server withdrawn refresh")
            crl_peer.server_failure(
                server_existing, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="server old CRL after withdrawn refresh",
                expected="CrlNumberTooLow", crl=(clean[0], 0),
            )

            client_dir = state_directory(work, "client-revocation-state")
            client_boot = state_wrapper(work, "client-bootstrap", client, client_dir, bootstrap=True)
            client_state = state_wrapper(work, "client-revocation-existing", client, client_dir, bootstrap=False)
            client_echo(client_boot, openssl, work, ca, identities["client_a"],
                        peer_identity, peer_root_der, clean, name="client-revocation-bootstrap-hrr")
            crl_peer.hrr_client_refusal(
                client_state, openssl, work, ca, peer_identity, peer_root_der, SCHEME,
                crl_identity, clean, updated,
            )
            check_state_matches(client_dir, updated_reference, "client withdrawn refresh")
            stale_client(client_state, peer_root_der, ca, identities["client_b"], (clean[0], 0),
                         expected="CrlNumberTooLow", label="client old CRL after withdrawn refresh")

            # Bootstrap mode cannot overwrite; normal mode requires a record;
            # state is scoped to the exact issuer and its codec is fail-closed.
            crl_peer.server_failure(
                server_boot, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="repeated bootstrap", expected="RecordExists",
                crl=(updated[0], 0),
            )
            missing_dir = state_directory(work, "missing-state")
            missing_wrapper = state_wrapper(work, "missing-state-peer", server, missing_dir, bootstrap=False)
            crl_peer.server_failure(
                missing_wrapper, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="missing state", expected="RecordMissing",
                crl=(clean[0], 0),
            )
            unknown_ca = mldsa.create_ca(
                openssl, work, "unknown-state-issuer", "/CN=Unknown Onyx State Issuer", with_ski=True,
            )
            missing_unknown_issuer_crl = work / "missing-unknown-issuer.crl.der"
            crl_peer.server_failure(
                server_existing, SCHEME, unknown_ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="unknown issuer", expected="CrlIssuerMismatch",
                crl=(missing_unknown_issuer_crl, 0),
            )
            corrupt_dir = state_directory(work, "corrupt-state")
            corrupt_record = corrupt_dir / STATE_RECORD
            damaged = bytearray((shared / STATE_RECORD).read_bytes())
            damaged[0] ^= 1
            corrupt_record.write_bytes(damaged)
            corrupt_record.chmod(0o600)
            corrupt_wrapper = state_wrapper(work, "corrupt-state-peer", server, corrupt_dir, bootstrap=False)
            crl_peer.server_failure(
                corrupt_wrapper, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="corrupt state", expected="InvalidEncoding",
                crl=(updated[0], 0),
            )

            # A caller floor survives a missing file; a pending refresh survives
            # its own missing file and rejects the same old list after restart.
            floor_dir = state_directory(work, "failed-acquisition-floor")
            floor_boot = state_wrapper(work, "floor-bootstrap", server, floor_dir, bootstrap=True)
            floor_existing = state_wrapper(work, "floor-existing", server, floor_dir, bootstrap=False)
            missing_crl = work / "missing-high-floor.crl.der"
            crl_peer.server_failure(
                floor_boot, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="raise floor before missing CRL",
                expected="FileNotFound", crl=(missing_crl, updated[1]),
            )
            crl_peer.server_failure(
                floor_existing, SCHEME, ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"], label="persisted raised floor",
                expected="CrlNumberTooLow", crl=(clean[0], 0),
            )

            pending_dir = state_directory(work, "pending-refresh-state")
            pending_boot = state_wrapper(work, "pending-bootstrap", client, pending_dir, bootstrap=True)
            pending_existing = state_wrapper(work, "pending-existing", client, pending_dir, bootstrap=False)
            client_echo(pending_boot, openssl, work, ca, identities["client_b"],
                        peer_identity, peer_root_der, clean, name="pending-refresh-bootstrap-hrr")
            missing_refresh = work / "missing-refresh.crl.der"
            client_refresh_failure(
                pending_existing, openssl, work, ca, identities["client_b"], peer_identity, peer_root_der,
                clean, (missing_refresh, 0), expected="FileNotFound", label="missing refresh source",
            )
            stale_client(pending_existing, peer_root_der, ca, identities["client_b"], (clean[0], 0),
                         expected="CrlNumberTooLow", label="pending refresh after restart")
            client_echo(pending_existing, openssl, work, ca, identities["client_b"],
                        peer_identity, peer_root_der, updated, name="pending-refresh-updated-recovery-hrr")

            # An active server holds the shared directory flock for its lifetime;
            # another role cannot open that state before connecting.
            contention_log = work / "contention-holder.server.log"
            with server_peer.server_process(
                server_existing, SCHEME, "stable", ca["der"], identities["server_b"]["leaf"]["der"],
                identities["server_b"]["key"]["encoded"], contention_log, crl=updated,
            ):
                stale_client(client_existing, peer_root_der, ca, identities["client_b"],
                             (updated[0], 0), expected="DirectoryBusy", label="cross-role state contention")

        print(
            "PASS Armor ML-DSA persistent issuer CRL state: 8 verified HRR echoes across server/client "
            "restart and shared-issuer reuse; server and client refresh withdrawals persisted; old-list "
            "floor refusals in both roles; RecordExists, RecordMissing, CrlIssuerMismatch, InvalidEncoding, "
            "DirectoryBusy, failed-acquisition floor persistence, and pending-refresh restart refusal"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA state interop: {exc}")
