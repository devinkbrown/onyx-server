#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prove custody and mixed workers accept their distinct listener modes.

    python3 -B tools/armor_custody_listener_modes.py \
      --mixed-server .zig-cache/rmap-custody-listener-final/debug/issuer-server \
      --signer .zig-cache/rmap-custody-interval/debug/signer \
      --server .zig-cache/rmap-custody-listener-final/debug/server \
      --armor .zig-cache/rmap-verified-path/debug/bin/armor \
      --openssl .zig-cache/rmap-ossl4/openssl-4.1.1/apps/openssl [--qemu QEMU]

The mixed server argument is an executable or wrapper that accepts the native
server arguments. All credentials and CRL state are disposable, and both real
TLS clients connect only to loopback sockets created by this test.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import socket
import sys
import tempfile

import armor_custody_interop as custody
import armor_custody_listener as inherited
import armor_custody_service as service
import armor_custody_service_listener as service_listener
import armor_custody_strict as strict
import armor_mixed_crl_interop as mixed_crl
import armor_mixed_handoff as mixed_handoff
import armor_mixed_interop as mixed
import armor_mldsa_server_interop as tls_peer
import armor_pq_interop as pq

require = custody.require
ISSUER = "mldsa65"
MIXED_POLICY = "prefer-pq"
SUITE = tls_peer.SUITES[1]


def listener_state(listener: socket.socket) -> tuple[object, ...]:
    fd = listener.fileno()
    stat = os.fstat(fd)
    return (
        fd,
        stat.st_dev,
        stat.st_ino,
        listener.getsockname(),
        listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
        fcntl.fcntl(fd, fcntl.F_GETFL),
        fcntl.fcntl(fd, fcntl.F_GETFD),
    )


def unchanged(listener: socket.socket, before: tuple[object, ...], label: str) -> None:
    require(listener_state(listener) == before, f"{label}: listener descriptor or flags changed")


def bootstrap_mixed_states(executable: Path, openssl: str, work: Path):
    pq_a, ed_a, _, _, clean_pq, clean_ed, _, _ = mixed_crl.make_issuers_and_identities(
        openssl, work,
    )
    # Remove the disposable key files before starting either TLS worker.
    for path in (pq_a.ca["key"], ed_a.ca["key"]):
        path.unlink()
    for label in ("mixed-pq-a", "mixed-ed-a", "mixed-pq-b", "mixed-ed-b"):
        path = work / f"{label}.pk8.der"
        path.unlink()

    base_pq = work / "base-pq-state"
    base_ed = work / "base-ed-state"
    mixed_crl.make_state_dir(base_pq)
    mixed_crl.make_state_dir(base_ed)
    with mixed_crl.mixed_server(
        executable, work, pq_a, ed_a, MIXED_POLICY, 1, "stable", clean_pq,
        clean_ed, base_pq, base_ed, bootstrap=True,
    ) as (process, peer_address, log):
        receipt = mixed.echo(openssl, work, peer_address, pq_a,
                             mixed_crl.ALGORITHMS, False, SUITE)
        tls_peer.server_result(process, log, (receipt,))
    require(mixed_crl.state_record(base_pq).is_file() and
            mixed_crl.state_record(base_ed).is_file(),
            "mixed issuer state bootstrap did not create both records")
    return pq_a, ed_a, clean_pq, clean_ed, base_pq, base_ed


def blocking_mixed_accept(args, work: Path, custody_identity,
                          pq_identity: mixed.Identity, ed_identity: mixed.Identity,
                          clean_pq, clean_ed, base_pq: Path, base_ed: Path) -> None:
    state_pq, state_ed = mixed_crl.clone_states(base_pq, base_ed, work / "blocking-state")
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        before = listener_state(listener)
        require(os.get_blocking(listener.fileno()), "first listener was not blocking")
        client_log = work / "blocking-client.log"
        with mixed_handoff.managed_client(
            args.openssl, client_log, mixed_handoff.address(listener.getsockname()), pq_identity.ca["cert"],
            SUITE, retry=False,
        ) as client:
            pq.until(client, client_log, b"ClientHello")
            mixed_handoff.backlog_readable(listener, True, "queued blocking TLS client disappeared")
            service_listener.socket_refusal(
                stack, args, custody_identity, listener,
                (str(listener.fileno()), str(listener.getsockname()[1])),
                "InvalidInheritedListener", "blocking custody listener refusal",
            )
            unchanged(listener, before, "blocking custody refusal")
            mixed_handoff.backlog_readable(listener, True, "blocking custody refusal consumed the queued TLS client")

            log = work / "blocking-mixed-worker.log"
            with mixed_handoff.managed_peer(
                args.mixed_server, log, listener, port, pq_identity, ed_identity,
                MIXED_POLICY, "stable", clean_pq, clean_ed, state_pq, state_ed,
            ) as process:
                mixed_handoff.send_keys(process, pq_identity, ed_identity)
                mixed_handoff.wait_same_listener(process, log, port, case="blocking", role="mixed")
                unchanged(listener, before, "mixed worker adoption")
                mixed_handoff.complete_echo(
                    client, client_log, pq_identity, SUITE,
                    retry=False, label="blocking mixed listener",
                )
                expected = tls_peer.pass_line(
                    pq_identity.scheme, False, "A", len(tls_peer.ECHO),
                )
                tls_peer.server_result(process, log, (expected,))
            unchanged(listener, before, "blocking mixed TLS success")
            mixed_handoff.backlog_readable(listener, False, "blocking listener retained a completed connection")
    print("PASS blocking listener retained the queued client through custody refusal and mixed TLS acceptance")


def nonblocking_custody_accept(args, work: Path, custody_identity,
                               custody_state: Path, custody_crl,
                               pq_identity: mixed.Identity, ed_identity: mixed.Identity,
                               clean_pq, clean_ed, base_pq: Path, base_ed: Path) -> None:
    state_pq, state_ed = mixed_crl.clone_states(base_pq, base_ed, work / "nonblocking-state")
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        before = listener_state(listener)
        require(not os.get_blocking(listener.fileno()), "second listener was not nonblocking")
        client = inherited.queue_client(stack, args, listener, custody_identity, retry=False)
        mixed_handoff.backlog_readable(listener, True, "queued custody TLS client was absent")

        mixed_handoff.inherited_startup_failure(
            args.mixed_server, listener, listener.getsockname()[1],
            pq_identity, ed_identity, MIXED_POLICY, "stable", clean_pq, clean_ed,
            state_pq, state_ed, "InvalidInheritedListener",
        )
        unchanged(listener, before, "nonblocking mixed refusal")
        for source, retained in ((base_pq, state_pq), (base_ed, state_ed)):
            require(mixed_crl.state_record(source).read_bytes() == mixed_crl.state_record(retained).read_bytes(),
                    "mixed refusal changed the issuer state")
        mixed_handoff.backlog_readable(listener, True, "nonblocking mixed refusal consumed the queued TLS client")

        with service.AdmissionControl.start(
            args, custody_identity, custody_state, custody_crl, 1, bootstrap=False,
        ) as signer:
            info = inherited.start_worker(stack, args, signer, custody_identity, listener)
            inherited.wait_accepted(listener, info)
            inherited.finish_client(client, custody_identity, info)
            require(signer.result() == (info[0], service.SIGNED),
                    "custody listener did not produce the exact signed result")
            require(signer.finish(failed=False) == {info[0]: service.SIGNED},
                    "custody listener returned an unexpected signer receipt set")

        unchanged(listener, before, "nonblocking custody TLS success")
        mixed_handoff.backlog_readable(listener, False, "nonblocking listener retained a completed connection")
    print("PASS nonblocking listener retained the queued client through mixed refusal and custody TLS acceptance")


def exercise(args, work: Path) -> None:
    work.mkdir(mode=0o700)
    mixed_work = work / "mixed-fixtures"
    mixed_work.mkdir(mode=0o700)
    pq_identity, ed_identity, clean_pq, clean_ed, base_pq, base_ed = bootstrap_mixed_states(
        args.mixed_server, args.openssl, mixed_work,
    )

    custody_work = work / "custody-fixtures"
    custody_work.mkdir(mode=0o700)
    identities, custody_crl, _, _ = strict.provision(args.openssl, custody_work, ISSUER)
    custody_identity = identities[ISSUER]
    custody_state = custody.state_directory(custody_work, "state")
    original = strict.accept(
        args, custody_identity, ISSUER, custody_state, custody_crl,
        bootstrap=True, retry=False,
    )

    blocking_mixed_accept(
        args, work, custody_identity, pq_identity, ed_identity,
        clean_pq, clean_ed, base_pq, base_ed,
    )
    nonblocking_custody_accept(
        args, work, custody_identity, custody_state, custody_crl,
        pq_identity, ed_identity, clean_pq, clean_ed, base_pq, base_ed,
    )
    require(custody.record_bytes(custody_state) == original, "custody trial changed the issuer state")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mixed-server", required=True, type=Path,
                        help="native mixed server or executable wrapper")
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--qemu", type=Path,
                        help="optional runner for the custody signer and worker")
    args = parser.parse_args()
    for flag in ("mixed_server", "signer", "server", "armor"):
        path = getattr(args, flag).resolve()
        require(path.is_file() and os.access(path, os.X_OK),
                f"{flag.replace('_', '-')} executable is unavailable")
        setattr(args, flag, path)
    if args.qemu is not None:
        args.qemu = str(args.qemu.resolve())
    if "/" in args.openssl:
        args.openssl = str(Path(args.openssl).resolve())

    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor,
                           args.qemu, None)
    mixed_crl.version_check(args.openssl)
    with tempfile.TemporaryDirectory(prefix="custody-listener-modes-",
                                     dir=custody.cache_directory()) as temporary:
        exercise(args, Path(temporary) / "run")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody listener modes ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
