#!/usr/bin/env python3
"""Exercise process handoff on one supervisor-owned mixed TLS listener.

    python3 -B tools/armor_mixed_handoff.py \
      --server .zig-cache/armor-mldsa-server [--openssl openssl]

The supervisor keeps one loopback listening socket open while consecutive
experimental peers inherit it. Disposable keys, CRLs and state stay under
.zig-cache. Workers receive key bytes only through their own stdin pipes.
"""

from __future__ import annotations

import argparse
import contextlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile

import armor_mixed_crl_interop as crl
import armor_mixed_hrr_gate as hrr_gate
import armor_mixed_interop as mixed
import armor_mixed_listener_checks as listener_checks
import armor_mldsa_server_interop as server
import armor_pq_interop as pq

ALGORITHMS = f"{crl.PQ_SCHEME}:{crl.ED_SCHEME}:{mixed.EC}"
HRR_RANDOM = crl.HRR_RANDOM
check = mixed.check


def address(value: tuple[str, int]) -> str:
    return f"{value[0]}:{value[1]}"


def backlog_readable(listener: socket.socket, expected: bool, label: str, timeout: float = 0.0) -> None:
    ready, _, _ = select.select([listener], [], [], timeout)
    check((listener in ready) == expected, f"{label}: listener backlog readability differed",
          f"expected={expected} ready={listener in ready}")


def checkpoint_args(pq_record: bytes, ed_record: bytes) -> tuple[str, ...]:
    return ("--pq-crl-checkpoint", pq_record.hex(), "--ed-crl-checkpoint", ed_record.hex())


def spawn_peer(
    executable: Path,
    log: Path,
    listener: socket.socket,
    port: int,
    pq_identity: mixed.Identity,
    ed_identity: mixed.Identity,
    policy: str,
    action: str,
    pq_crl: tuple[Path, int],
    ed_crl: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    *,
    refresh: tuple[str, Path, int] | None = None,
    checkpoints: tuple[bytes, bytes] | None = None,
) -> subprocess.Popen:
    argv = crl.server_args(
        executable, pq_identity, ed_identity, policy, 1, action,
        pq_crl, ed_crl, pq_state, ed_state, refresh=refresh,
    )
    if checkpoints is not None:
        argv.extend(checkpoint_args(*checkpoints))
    argv.extend(("--mixed-listener-fd", str(listener.fileno()), str(port)))
    with log.open("wb") as output:
        return subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.STDOUT,
            pass_fds=(listener.fileno(),),
        )


@contextlib.contextmanager
def managed_peer(*args, **kwargs):
    process = spawn_peer(*args, **kwargs)
    try:
        check(process.stdin is not None, "inherited-listener peer stdin was unavailable")
        yield process
    finally:
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def send_keys(process: subprocess.Popen, pq_identity: mixed.Identity,
              ed_identity: mixed.Identity) -> None:
    check(process.stdin is not None and not process.stdin.closed,
          "server key pipe was not open")
    process.stdin.write(crl.key_input(pq_identity, ed_identity))
    process.stdin.flush()
    process.stdin.close()


def _status(code: int | None) -> str:
    if code is None:
        return "still running"
    if code < 0:
        try:
            return f"signal {signal.Signals(-code).name}"
        except ValueError:
            return f"signal {-code}"
    return f"exit {code}"


def wait_same_listener(process: subprocess.Popen, log: Path, port: int, *, case: str, role: str) -> None:
    where = f"case={case} role={role}"
    try:
        observed = server.wait_listening(process, log)
    except RuntimeError:
        code = process.poll()
        timeout = "timeout, " if code is None else ""
        failure = f"{where}: listener not ready ({timeout}{_status(code)})"
    except OSError:
        code = process.poll()
        failure = f"{where}: listener log I/O failure ({_status(code)})"
    else:
        code = process.poll()
        check(code is None, f"{where}: peer exited after reporting listener ({_status(code)})")
        check(observed == f"127.0.0.1:{port}", f"{where}: server did not adopt the supervisor listener")
        return
    # Leave the handler before raising. The helper's exception may contain
    # a log excerpt or a local path, even when chaining is suppressed.
    raise RuntimeError(failure) from None


def inherited_startup_failure(
    executable: Path,
    listener: socket.socket,
    port: int,
    pq_identity: mixed.Identity,
    ed_identity: mixed.Identity,
    policy: str,
    action: str,
    pq_crl: tuple[Path, int],
    ed_crl: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    expected: str,
    *,
    extra: tuple[str, ...] = (),
) -> None:
    argv = crl.server_args(
        executable, pq_identity, ed_identity, policy, 1, action,
        pq_crl, ed_crl, pq_state, ed_state,
    )
    argv.extend(extra)
    argv.extend(("--mixed-listener-fd", str(listener.fileno()), str(port)))
    result = subprocess.run(
        argv,
        input=crl.key_input(pq_identity, ed_identity),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=(listener.fileno(),),
        timeout=5,
        check=False,
    )
    check(result.returncode == 1 and result.stdout == b"" and
          result.stderr == f"armor_mldsa_server: {expected}\n".encode(),
          f"inherited-listener startup did not refuse with {expected}")


def start_queued_openssl(
    openssl: str,
    log: Path,
    addr: str,
    ca: Path,
    suite: str,
    *,
    retry: bool,
) -> subprocess.Popen:
    argv = server.openssl_client_args(openssl, addr, ca, suite, retry)
    argv += ("-sigalgs", ALGORITHMS, "-ign_eof")
    with log.open("wb") as output:
        return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)


def stop_client(client: subprocess.Popen) -> None:
    if client.stdin is not None and not client.stdin.closed:
        client.stdin.close()
    if client.poll() is None:
        client.terminate()
        try:
            client.wait(timeout=3)
        except subprocess.TimeoutExpired:
            client.kill()
            client.wait()


@contextlib.contextmanager
def managed_client(*args, **kwargs):
    client = start_queued_openssl(*args, **kwargs)
    try:
        yield client
    finally:
        stop_client(client)


def complete_echo(
    client: subprocess.Popen,
    client_log: Path,
    selected: mixed.Identity,
    suite: str,
    *,
    retry: bool,
    label: str,
) -> None:
    check(client.stdin is not None, f"{label}: OpenSSL stdin was unavailable")
    client.stdin.write(server.ECHO)
    client.stdin.flush()
    pq.until(client, client_log, server.ECHO)
    client.stdin.close()
    check(client.wait(timeout=20) == 0, f"{label}: OpenSSL echo did not finish",
          client_log.read_text(encoding="ascii", errors="replace")[-3000:])
    raw = client_log.read_bytes()
    mixed.check_offers(raw, ALGORITHMS, retry)
    server.check_open_ssl_session(raw, selected.leaf, selected.scheme, suite, retry, server.ECHO)
    received_close = [line for line in raw.splitlines() if line.startswith(b"<<< ") and
                      b"Alert" in line and b"close_notify" in line]
    check(len(received_close) == 1, f"{label}: expected one incoming TLS close_notify",
          raw[-600:].decode("ascii", "replace"))


def exact_withdrawal(client: subprocess.Popen, client_log: Path, label: str) -> None:
    status = client.wait(timeout=20)
    raw = client_log.read_bytes()
    check(status != 0, f"{label}: OpenSSL accepted withdrawn credentials")
    mixed.check_offers(raw, ALGORITHMS, True)
    crl.check_refusal_trace(raw, hellos=2, server_hellos=1, label=label)


def check_state_floor(path: Path, number: int, label: str) -> None:
    value = crl.state_record(path).read_bytes()
    check(value[5] == 0x01, f"{label}: expected a verified snapshot without a pending refresh")
    check(int.from_bytes(value[6:26], "big") == number and
          int.from_bytes(value[58:78], "big") == number,
          f"{label}: unexpected retained minimum or verified CRL number")


def case(
    executable: Path,
    openssl: str,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    pq_b: mixed.Identity,
    ed_b: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    updated_pq: tuple[Path, int],
    updated_ed: tuple[Path, int],
    base_pq: Path,
    base_ed: Path,
    *,
    policy: str,
    action: str,
    revoked_side: str | None,
    label: str,
    successor_policy: str | None = None,
) -> tuple[bytes, bytes]:
    state_pq, state_ed = crl.clone_states(base_pq, base_ed, work / f"{label}-state")

    def snapshots() -> tuple[bytes, bytes]:
        return crl.state_record(state_pq).read_bytes(), crl.state_record(state_ed).read_bytes()

    successor_policy = successor_policy or policy
    selected_a = pq_a if policy == "prefer-pq" else ed_a
    selected_b = pq_b if successor_policy == "prefer-pq" else ed_b
    refresh = None
    if revoked_side == "pq":
        refresh = ("pq", updated_pq[0], updated_pq[1])
    elif revoked_side == "ed":
        refresh = ("ed", updated_ed[0], updated_ed[1])
    current_pq_before, current_ed_before = snapshots()
    alternate_pq, alternate_ed = crl.clone_states(base_pq, base_ed, work / f"{label}-alternate")
    suite_a = server.SUITES[0]
    suite_b = server.SUITES[1]

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as supervisor:
        supervisor.set_inheritable(False)
        supervisor.bind(("127.0.0.1", 0))
        supervisor.listen(8)
        port = supervisor.getsockname()[1]
        backlog_readable(supervisor, False, f"{label} before A")

        a_log = work / f"{label}-server-a.log"
        with managed_peer(
            executable, a_log, supervisor, port, pq_a, ed_a, policy, action,
            clean_pq, clean_ed, state_pq, state_ed, refresh=refresh,
            checkpoints=snapshots() if refresh is not None else None,
        ) as a_server:
            send_keys(a_server, pq_a, ed_a)
            wait_same_listener(a_server, a_log, port, case=label, role="A")

            a_client_log = work / f"{label}-client-a.log"
            with hrr_gate.HRRGate(("127.0.0.1", port), timeout=20.0) as gate:
                with managed_client(
                    openssl, a_client_log, address(gate.address), selected_a.ca["cert"],
                    suite_a, retry=True,
                ) as a_client:
                    receipt = gate.wait_ready()
                    check(receipt.random == HRR_RANDOM and receipt.count == 1 and
                          receipt.record_length > 0,
                          f"{label}: supervisor HRR receipt was not the exact single retry")
                    backlog_readable(supervisor, False, f"{label} after A HRR")

                    # Sharing either live directory alone must exclude a second worker.
                    for locked_pq, locked_ed in ((state_pq, alternate_ed), (alternate_pq, state_ed),
                                                 (state_pq, state_ed)):
                        inherited_startup_failure(
                            executable, supervisor, port, pq_b, ed_b, successor_policy, "stable",
                            clean_pq, clean_ed, locked_pq, locked_ed, "DirectoryBusy",
                        )
                        backlog_readable(supervisor, False, f"{label} after busy B startup")

                    b_log = work / f"{label}-server-b.log"
                    with managed_peer(
                        executable, b_log, supervisor, port, pq_b, ed_b, successor_policy, "stable",
                        updated_pq, updated_ed, state_pq, state_ed,
                    ) as b_server:
                        # B inherits the socket now, but receives no keys while A
                        # still owns both issuer stores.
                        b_client_log = work / f"{label}-client-b.log"
                        with managed_client(
                            openssl, b_client_log, f"127.0.0.1:{port}", selected_b.ca["cert"],
                            suite_b, retry=False,
                        ) as b_client:
                            backlog_readable(supervisor, True, f"{label} queued B ClientHello", 5.0)

                            gate.release()
                            if revoked_side is None:
                                complete_echo(
                                    a_client, a_client_log, selected_a, suite_a,
                                    retry=True, label=f"{label} A",
                                )
                                server.server_result(
                                    a_server, a_log,
                                    (server.pass_line(selected_a.scheme, True, "A", len(server.ECHO)),),
                                )
                                gate.confirm_verified_close()
                            else:
                                exact_withdrawal(a_client, a_client_log, f"{label} A withdrawal")
                                server.server_result(
                                    a_server, a_log,
                                    ("armor_mldsa_server: WithdrawnCredential",), 1,
                                )
                                sibling_state = state_ed if revoked_side == "pq" else state_pq
                                sibling_before = current_ed_before if revoked_side == "pq" else current_pq_before
                                check(crl.state_record(sibling_state).read_bytes() == sibling_before,
                                      f"{label}: withdrawal changed the sibling CRL record")

                                # Both original lists, so only the refreshed side
                                # can cause a refusal. Never advance its sibling.
                                withdrawn = snapshots()
                                inherited_startup_failure(
                                    executable, supervisor, port, pq_b, ed_b, policy, "stable",
                                    (clean_pq[0], 0), (clean_ed[0], 0), state_pq, state_ed,
                                    "CrlNumberTooLow",
                                )
                                check(snapshots() == withdrawn, f"{label}: stale probe changed issuer state")
                                backlog_readable(supervisor, True,
                                                 f"{label} after stale-floor probe")

                            # A has exited and released both stores. B receives
                            # its own key bytes only now, then accepts the same
                            # queued TCP connection.
                            backlog_readable(supervisor, True, f"{label} before B keys")
                            send_keys(b_server, pq_b, ed_b)
                            wait_same_listener(b_server, b_log, port, case=label, role="B")
                            complete_echo(
                                b_client, b_client_log, selected_b, suite_b,
                                retry=False, label=f"{label} B",
                            )
                            server.server_result(
                                b_server, b_log,
                                (server.pass_line(selected_b.scheme, False, "A", len(server.ECHO)),),
                            )
                            backlog_readable(supervisor, False, f"{label} after B accepted")

    # Check B's own publication before any subsequent process opens the stores.
    check_state_floor(state_pq, updated_pq[1], f"{label} final PQ store")
    check_state_floor(state_ed, updated_ed[1], f"{label} final Ed store")
    accepted = snapshots()

    # Once B has installed both successors, each issuer's old list must be
    # refused independently while the sibling remains current.
    current_pq = (updated_pq[0], 0)
    current_ed = (updated_ed[0], 0)
    stale_pq = (clean_pq[0], 0)
    stale_ed = (clean_ed[0], 0)
    crl.expected_startup_failure(
        executable, work, pq_b, ed_b, policy, stale_pq, current_ed,
        state_pq, state_ed, "CrlNumberTooLow",
    )
    crl.expected_startup_failure(
        executable, work, pq_b, ed_b, policy, current_pq, stale_ed,
        state_pq, state_ed, "CrlNumberTooLow",
    )
    for identity_policy in ("prefer-pq", "prefer-ed"):
        withdrawn_pq, withdrawn_ed = ((pq_a, ed_b) if identity_policy == "prefer-pq"
                                      else (pq_b, ed_a))
        crl.expected_startup_failure(
            executable, work, withdrawn_pq, withdrawn_ed, identity_policy,
            current_pq, current_ed, state_pq, state_ed, "WithdrawnCredential",
        )
    check(snapshots() == accepted, f"{label}: startup refusals changed saved issuer state")
    print(f"PASS {label} on one inherited listener")
    return accepted


def restore_listener(
    executable: Path,
    openssl: str,
    work: Path,
    identities: tuple[mixed.Identity, mixed.Identity],
    backups: tuple[Path, Path],
    checkpoints: tuple[bytes, bytes],
    old_lists: tuple[Path, Path],
    current_lists: tuple[Path, Path],
) -> None:
    """Restore both issuers from an older backup with a live client in the queue."""
    flags = checkpoint_args(*checkpoints)
    pq_record, ed_record = checkpoints
    damaged_ed = ed_record[:-1] + bytes([ed_record[-1] ^ 1])
    invalid = (
        (flags[:2], "InvalidArguments"),
        (flags[2:], "InvalidArguments"),
        (flags + flags[:2], "InvalidArguments"),
        (flags + flags[2:], "InvalidArguments"),
        (checkpoint_args(ed_record, ed_record), "CrlIssuerMismatch"),
        (checkpoint_args(pq_record, pq_record), "CrlIssuerMismatch"),
        (checkpoint_args(pq_record, damaged_ed), "InvalidEncoding"),
    )
    for side, policy in enumerate(("prefer-pq", "prefer-ed")):
        states = crl.clone_states(*backups, work / f"restored-{policy}")

        def records() -> tuple[bytes, bytes]:
            return crl.state_record(states[0]).read_bytes(), crl.state_record(states[1]).read_bytes()

        before = records()
        check(all(a != b for a, b in zip(before, checkpoints)), "restore fixture needs two older records")
        selected = identities[side]
        suite = server.SUITES[0]
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            client_log = work / f"restore-{policy}-client.log"
            with managed_client(
                openssl, client_log, address(listener.getsockname()), selected.ca["cert"], suite, retry=False,
            ) as client:
                backlog_readable(listener, True, "restore queue", 5.0)

                def refuse(lists: tuple[Path, Path], extra: tuple[str, ...], reason: str,
                           minima: tuple[int, int] = (0, 0)) -> None:
                    inherited_startup_failure(
                        executable, listener, port, *identities, policy, "stable",
                        (lists[0], minima[0]), (lists[1], minima[1]), *states, reason, extra=extra,
                    )
                    backlog_readable(listener, True, f"restore after {reason}")

                for bad_flags, reason in invalid:
                    refuse(current_lists, bad_flags, reason)
                    check(records() == before, f"{reason} changed a store before checking both issuers")
                for minima in ((1 << 159, 0), (0, 1 << 159)):
                    refuse(current_lists, flags, "CrlNumberTooHigh", minima)
                    check(records() == before, "invalid minimum changed an issuer store")

                # Pin both histories even when opening the first CRL fails. A
                # later process with just the local files must retain both.
                stale_pq = (old_lists[0], current_lists[1])
                stale_ed = (current_lists[0], old_lists[1])
                if side == 0:
                    refuse((work / "missing-list.der", current_lists[1]), flags, "FileNotFound")
                    check(records() == checkpoints, "missing first CRL lost a restored checkpoint")
                refuse((stale_pq, stale_ed)[side], flags, "CrlNumberTooLow")
                check(records() == checkpoints, "restore failed to retain both independent checkpoints")
                for stale in (stale_pq, stale_ed):
                    refuse(stale, (), "CrlNumberTooLow")
                    check(records() == checkpoints, "unguarded restart changed a restored decision")

                log = work / f"restore-{policy}-server.log"
                with managed_peer(
                    executable, log, listener, port, *identities, policy, "stable",
                    (current_lists[0], 0), (current_lists[1], 0), *states, checkpoints=checkpoints,
                ) as process:
                    send_keys(process, *identities)
                    wait_same_listener(process, log, port, case=policy, role="restore")
                    complete_echo(client, client_log, selected, suite, retry=False, label=policy)
                    expected = server.pass_line(selected.scheme, False, "A", len(server.ECHO))
                    server.server_result(process, log, (expected,))
                    backlog_readable(listener, False, "restore accepted client")
                check(records() == checkpoints, "successful recovery changed a restored decision")
        print(f"PASS {policy} checkpoint recovery preserved both histories and the original queued connection")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="experimental mixed Armor v2 server")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    executable = args.server.resolve()
    check(executable.is_file() and os.access(executable, os.X_OK),
          "mixed server executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = server.cache_directory()
        print(crl.version_check(openssl))
        with tempfile.TemporaryDirectory(prefix="armor-mixed-handoff-", dir=cache) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            pq_a, ed_a, pq_b, ed_b, clean_pq, clean_ed, updated_pq, updated_ed = \
                crl.make_issuers_and_identities(openssl, work)
            base_pq = work / "base-pq-state"
            base_ed = work / "base-ed-state"
            crl.make_state_dir(base_pq)
            crl.make_state_dir(base_ed)

            # Establish valid issuer-bound records using the disposable test PKI.
            crl.successful_echoes(
                executable, openssl, work, pq_a, ed_a, clean_pq, clean_ed, base_pq, base_ed,
            )
            check(crl.state_record(base_pq).is_file() and crl.state_record(base_ed).is_file(),
                  "bootstrap did not create both issuer-bound state records")
            listener_checks.check_listener_refusals(
                executable, work, pq_b, ed_b, updated_pq, updated_ed, base_pq, base_ed,
            )
            base_bytes = (
                crl.state_record(base_pq).read_bytes(),
                crl.state_record(base_ed).read_bytes(),
            )

            cases = (
                ("prefer-pq", "stable", None, "pq-stable", None),
                ("prefer-ed", "stable", None, "ed-stable", None),
                ("prefer-pq", "revoke", "pq", "pq-revoke", None),
                ("prefer-ed", "revoke", "ed", "ed-revoke", None),
                ("prefer-pq", "stable", None, "pq-to-ed", "prefer-ed"),
                ("prefer-ed", "stable", None, "ed-to-pq", "prefer-pq"),
            )
            retained = None
            for policy, action, revoked_side, label, next_policy in cases:
                accepted = case(
                    executable, openssl, work, pq_a, ed_a, pq_b, ed_b,
                    clean_pq, clean_ed, updated_pq, updated_ed, base_pq, base_ed,
                    policy=policy, action=action, revoked_side=revoked_side, label=label,
                    successor_policy=next_policy,
                )
                if retained is None:
                    retained = accepted
                check(accepted == retained, f"{label}: handoffs disagreed on issuer history")

            restore_listener(
                executable, openssl, work, (pq_b, ed_b), (base_pq, base_ed), retained,
                (clean_pq[0], clean_ed[0]), (updated_pq[0], updated_ed[0]),
            )
            check((crl.state_record(base_pq).read_bytes(), crl.state_record(base_ed).read_bytes())
                  == base_bytes, "handoff cases changed the baseline CRL stores")
            print(
                "PASS mixed inherited-listener handoff: supervisor retained one socket, A completed "
                "the held HRR or withdrew before proof, queued B completed on the same socket, both "
                "preferences and scoped CRL floors survived the process transition"
            )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        sys.exit(f"FAIL mixed inherited-listener handoff: {exc}")
