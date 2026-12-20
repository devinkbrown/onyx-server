#!/usr/bin/env python3
"""Exercise externally retained Armor ML-DSA CRL checkpoints after restore.

    python3 -B tools/armor_mldsa_recovery_interop.py \
        --server .zig-cache/armor-mldsa-server \
        --client .zig-cache/armor-mldsa-client [--openssl openssl]

Disposable credentials and CRL state live under this repository's private
.zig-cache. TLS traffic stays on loopback, and seed-only keys are supplied only
on stdin. The checkpoint hex is copied from a fixed-size state file in a
separate supervisor directory, outside the restored local state directories.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

import armor_mldsa_crl_interop as crl_peer
import armor_mldsa_sign_interop as mldsa
import armor_mldsa_state_interop as state_peer

ROOT = state_peer.ROOT
SCHEME = state_peer.SCHEME
STATE_RECORD = state_peer.STATE_RECORD
check = state_peer.check
state_directory = state_peer.state_directory


def write_snapshot(directory: Path, snapshot: bytes) -> Path:
    record = directory / STATE_RECORD
    record.write_bytes(snapshot)
    record.chmod(0o600)
    return record


def state_wrapper(
    work: Path,
    name: str,
    executable: Path,
    directory: Path,
    *,
    bootstrap: bool = False,
    checkpoint_hex: str | None = None,
) -> Path:
    wrapper = work / f"{name}.sh"
    flag = "--bootstrap-crl-state" if bootstrap else "--crl-state"
    trailing = [flag, str(directory.resolve())]
    if checkpoint_hex is not None:
        trailing.extend(("--crl-checkpoint", checkpoint_hex))
    quoted_tail = " ".join(shlex.quote(item) for item in trailing)
    wrapper.write_text(
        "#!/bin/sh\nexec " + shlex.quote(str(executable.resolve())) + " \"$@\" " + quoted_tail + "\n",
        encoding="ascii",
    )
    wrapper.chmod(0o700)
    return wrapper


def make_numbered_crl(
    openssl: str,
    ca: dict[str, Path],
    work: Path,
    name: str,
    number: int,
    this_update: datetime,
    next_update: datetime,
) -> tuple[Path, int]:
    (ca["dir"] / "crlnumber").write_text(f"{number:040x}\n", encoding="ascii")
    generated = crl_peer.generate_crl(
        openssl,
        ca,
        work,
        name,
        last_update=this_update.strftime("%Y%m%d%H%M%SZ"),
        next_update=next_update.strftime("%Y%m%d%H%M%SZ"),
        verify_cert=ca["cert"],
    )
    actual = int(generated["number"])
    check(actual == number, f"{name} did not carry its requested CRL number")
    der = Path(generated["der"])
    return der, actual


def other_issuer_state(
    openssl: str,
    executable: Path,
    work: Path,
) -> tuple[dict[str, Path], dict[str, object], tuple[Path, int], Path]:
    ca = mldsa.create_ca(
        openssl, work, "recovery-other-root", "/CN=Onyx Armor Recovery Other Issuer", with_ski=True,
    )
    crl_peer.configure_crl_ca(openssl, ca)
    key = mldsa.generate_seed_only_key(openssl, work, SCHEME, "recovery-other-server")
    leaf = mldsa.issue_leaf(
        openssl, work, ca, key, "recovery-other-server", "server", san="localhost",
    )
    crl_obj = crl_peer.generate_crl(
        openssl, ca, work, "recovery-other-crl", verify_cert=ca["cert"],
    )
    crl = (Path(crl_obj["der"]), int(crl_obj["number"]))
    directory = state_directory(work, "other-issuer-state")
    bootstrap = state_wrapper(work, "other-issuer-bootstrap", executable, directory, bootstrap=True)
    identity = {"key": key, "leaf": leaf}
    state_peer.server_echo(bootstrap, openssl, work, ca, identity, crl, name="other-issuer", hrr=True)
    return ca, identity, crl, directory


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="experimental Armor ML-DSA server executable")
    parser.add_argument("--client", required=True, type=Path, help="experimental Armor ML-DSA client executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    server, client = args.server.resolve(), args.client.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        print(state_peer.version_checks(openssl, server, client))
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-recovery-interop-", dir=cache) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            ca, identities = state_peer.make_credentials(openssl, work)
            peer_identity, peer_root_der = state_peer.peer_server(openssl, work)

            base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
            next_update = base + timedelta(days=2)
            old_number = crl_peer.FIRST_CRL_NUMBER
            checkpoint_number = old_number + 1
            fresh_number = old_number + 2
            old_crl = make_numbered_crl(
                openssl, ca, work, "recovery-old", old_number,
                base - timedelta(minutes=5), next_update,
            )

            original_dir = state_directory(work, "old-local-state")
            original_boot = state_wrapper(work, "old-local-bootstrap", server, original_dir, bootstrap=True)
            state_peer.server_echo(
                original_boot, openssl, work, ca, identities["server_a"], old_crl,
                name="old-local-snapshot-server-hrr", hrr=True,
            )
            old_snapshot = (original_dir / STATE_RECORD).read_bytes()

            # The checkpoint issuer has since revoked the old server/client identities.
            crl_peer.revoke_leaf(openssl, ca, identities["server_a"]["leaf"])
            crl_peer.revoke_leaf(openssl, ca, identities["client_a"]["leaf"])
            checkpoint_crl = make_numbered_crl(
                openssl, ca, work, "recovery-checkpoint", checkpoint_number,
                base - timedelta(minutes=4), next_update,
            )
            fresh_crl = make_numbered_crl(
                openssl, ca, work, "recovery-fresh", fresh_number,
                base - timedelta(minutes=3), next_update,
            )
            same_number_conflict = make_numbered_crl(
                openssl, ca, work, "recovery-fresh-conflict", fresh_number,
                base - timedelta(minutes=2, seconds=30), next_update,
            )
            regressing_time = make_numbered_crl(
                openssl, ca, work, "recovery-regressing-time", fresh_number + 1,
                base - timedelta(minutes=3, seconds=30), next_update,
            )

            supervisor_dir = state_directory(work, "independent-supervisor-state")
            supervisor_boot = state_wrapper(
                work, "supervisor-bootstrap", server, supervisor_dir, bootstrap=True,
            )
            state_peer.server_echo(
                supervisor_boot, openssl, work, ca, identities["server_b"], checkpoint_crl,
                name="supervisor-newer-checkpoint-server-hrr", hrr=True,
            )
            supervisor_existing = state_wrapper(
                work, "supervisor-existing-client", client, supervisor_dir,
            )
            missing_refresh = work / "supervisor-missing-refresh.crl.der"
            state_peer.client_refresh_failure(
                supervisor_existing,
                openssl,
                work,
                ca,
                identities["client_b"],
                peer_identity,
                peer_root_der,
                checkpoint_crl,
                (missing_refresh, checkpoint_number),
                expected="FileNotFound",
                label="independent supervisor pending refresh",
            )
            checkpoint = (supervisor_dir / STATE_RECORD).read_bytes()
            checkpoint_hex = checkpoint.hex()
            check(checkpoint[5] == 3 and
                  int.from_bytes(checkpoint[6:26], "big") == checkpoint_number and
                  int.from_bytes(checkpoint[58:78], "big") == checkpoint_number,
                  "expected a pending refresh without an increase in the trusted minimum")

            # Restore each local directory from the saved older state bytes.
            server_local = state_directory(work, "restored-server-state")
            client_local = state_directory(work, "restored-client-state")
            server_record = write_snapshot(server_local, old_snapshot)
            client_record = write_snapshot(client_local, old_snapshot)
            server_with_guard = state_wrapper(
                work, "server-with-checkpoint", server, server_local, checkpoint_hex=checkpoint_hex,
            )
            client_with_guard = state_wrapper(
                work, "client-with-checkpoint", client, client_local, checkpoint_hex=checkpoint_hex,
            )
            server_without_guard = state_wrapper(work, "server-restored-state", server, server_local)
            client_without_guard = state_wrapper(work, "client-restored-state", client, client_local)

            server_identity = identities["server_b"]
            client_identity = identities["client_b"]
            server_leaf, server_key = server_identity["leaf"], server_identity["key"]
            client_leaf, client_key = client_identity["leaf"], client_identity["key"]
            assert isinstance(server_leaf, dict) and isinstance(server_key, dict)
            assert isinstance(client_leaf, dict) and isinstance(client_key, dict)

            # The independent checkpoint is reconciled before either stale list
            # can be used. The server must not listen and the client must not connect.
            crl_peer.server_failure(
                server_with_guard, SCHEME, ca["der"], server_leaf["der"], server_key,
                label="server restored below independent checkpoint", expected="CrlNumberTooLow",
                crl=(old_crl[0], 0),
            )
            crl_peer.client_preconnect_failure(
                client_with_guard, SCHEME, peer_root_der, ca["der"], client_leaf, client_key,
                crl=(old_crl[0], 0), expected="CrlNumberTooLow",
                label="client restored below independent checkpoint",
            )
            check(
                server_record.read_bytes() == checkpoint and client_record.read_bytes() == checkpoint,
                "checkpoint reconciliation did not persist the independent issuer floor",
            )

            # The minimum equals the signed number. Only the pending refresh
            # can prevent reuse of the last verified list across this restart.
            crl_peer.server_failure(
                server_without_guard, SCHEME, ca["der"], server_leaf["der"], server_key,
                label="server retained pending refresh", expected="CrlNumberTooLow",
                crl=(checkpoint_crl[0], 0),
            )
            crl_peer.client_preconnect_failure(
                client_without_guard, SCHEME, peer_root_der, ca["der"], client_leaf, client_key,
                crl=(checkpoint_crl[0], 0), expected="CrlNumberTooLow",
                label="client retained pending refresh",
            )

            check(server_record.read_bytes() == checkpoint and client_record.read_bytes() == checkpoint,
                  "a refused repeat lost the pending refresh")

            # Recovery requires a valid, strictly newer signed CRL; both roles
            # complete their normal exact-echo paths while presenting the checkpoint.
            state_peer.server_echo(
                server_with_guard, openssl, work, ca, server_identity, fresh_crl,
                name="server-fresh-crl-recovery-hrr", hrr=True,
            )
            state_peer.client_echo(
                client_with_guard, openssl, work, ca, client_identity,
                peer_identity, peer_root_der, fresh_crl,
                name="client-fresh-crl-recovery-hrr",
            )

            recovered = server_record.read_bytes()
            check(recovered == client_record.read_bytes() and recovered[5] == 1 and
                  int.from_bytes(recovered[6:26], "big") == fresh_number,
                  "recovered issuer history did not agree across TLS roles")
            for role in ("server", "client"):
                identity = identities[f"{role}_a"]
                if role == "server":
                    crl_peer.server_failure(
                        server_with_guard, SCHEME, ca["der"], identity["leaf"]["der"], identity["key"],
                        crl=(fresh_crl[0], 0), expected="WithdrawnCredential", label="withdrawn server",
                    )
                else:
                    state_peer.stale_client(
                        client_with_guard, peer_root_der, ca, identity, (fresh_crl[0], 0),
                        expected="WithdrawnCredential", label="withdrawn client",
                    )

            # A same-number CRL with different signed TBS content is rejected
            # after the fresh recovery snapshot has become the local history.
            crl_peer.server_failure(
                server_without_guard, SCHEME, ca["der"], server_leaf["der"], server_key,
                label="server same-number recovery conflict", expected="CrlNumberConflict",
                crl=(same_number_conflict[0], 0),
            )
            crl_peer.client_preconnect_failure(
                client_without_guard, SCHEME, peer_root_der, ca["der"], client_leaf, client_key,
                crl=(same_number_conflict[0], 0), expected="CrlNumberConflict",
                label="client same-number recovery conflict",
            )

            # A higher number cannot make an issuer's signed update history move backwards.
            crl_peer.server_failure(
                server_without_guard, SCHEME, ca["der"], server_leaf["der"], server_key,
                label="server regressing CRL update time", expected="CrlUpdateRollback",
                crl=(regressing_time[0], 0),
            )

            check(server_record.read_bytes() == recovered and client_record.read_bytes() == recovered,
                  "refusals changed the accepted issuer decision")
            check((supervisor_dir / STATE_RECORD).read_bytes() == checkpoint,
                  "a restored process changed the supervisor's independent history")

            # A valid state under another CA cannot consume this issuer's checkpoint.
            other_ca, other_identity, other_crl, other_state = other_issuer_state(openssl, server, work)
            other_key = other_identity["key"]
            other_leaf = other_identity["leaf"]
            assert isinstance(other_key, dict) and isinstance(other_leaf, dict)
            other_with_guard = state_wrapper(
                work, "other-issuer-with-checkpoint", server, other_state,
                checkpoint_hex=checkpoint_hex,
            )
            crl_peer.server_failure(
                other_with_guard, SCHEME, other_ca["der"], other_leaf["der"], other_key,
                label="checkpoint from mismatched issuer", expected="CrlIssuerMismatch",
                crl=(other_crl[0], 0),
            )

        print(
            "PASS Armor ML-DSA checkpoint recovery in both roles, pending equal-number refresh, "
            "revoked identities, conflicting histories, mismatched issuer and verified HRR echoes"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA checkpoint recovery: {exc}")
