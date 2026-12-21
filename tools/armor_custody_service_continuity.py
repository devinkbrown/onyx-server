#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Observe application records before and after two local signer changes."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import sys
import tempfile

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_listener as shared
import armor_custody_service as service
import armor_custody_service_lifecycle as lifecycle
import armor_custody_service_rollover as rollover
import armor_custody_strict as strict
import armor_mldsa_server_interop as peer

require = custody.require
A_START = b"armor-first-connection-before-switch\n"
A_AGAIN = b"armor-first-connection-after-switch\n"
B_START = b"armor-second-connection-before-return\n"


def connect(stack, args, listener, client, identity, state, source, *, bootstrap, echoes):
    """Return an authenticated worker after reaping its one-use signer."""
    with service.AdmissionControl.start(args, identity, state, source, 1, bootstrap=bootstrap) as signer:
        info = shared.start_worker(stack, args, signer, identity, listener, echoes=echoes)
        shared.wait_accepted(listener, info)
        shared.wait_established(client)
        require(signer.finish(failed=False) == {1: service.SIGNED},
                "signer did not deliver exactly one proof")
    require(info[1].poll() is None and not select.select([listener], [], [], 0)[0],
            "worker did not retain the accepted connection")
    return info


def refuse_activation(args, identity, state, source, expected):
    """The listener stays with the supervisor when signer activation fails."""
    with ExitStack() as stack:
        control, channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.enter_context(control)
        stack.enter_context(channel)
        command = custody.process_command(
            args.qemu, args.signer, "--admit", channel.fileno(), 1,
            identity.scheme, identity.ca["der"], identity.leaf,
            "--crl", *source, "--crl-state", state,
        )
        signer = batch.child(stack, command, (channel.fileno(),), private=True)
        channel.close()
        signer.stdin.write(identity.key)
        signer.stdin.close()
        lifecycle.check_exit(signer, failed=True)
        control.settimeout(2)
        require(not control.recv(64), "refused signer announced admission capacity")
    require(custody.record_bytes(state) == expected, "activation did not preserve the latest decision")


def record_limits(args, identity, issuer, state, source, expected):
    """A completed handshake alone does not satisfy a multi-record application check."""
    with ExitStack() as stack:
        listener = shared.create_listener(stack)
        initial = shared.socket_identity(listener)
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, source, 2, bootstrap=False,
        ))
        early = shared.start_worker(stack, args, signer, identity, listener, echoes=2)
        strict.strict_armor(args, early[2], identity, issuer, True)
        shared.wait_accepted(listener, early)
        service.check_worker(early[1], early[3], status=1,
                             errors=(b"armor_custody_server: IncompleteEcho\n",))
        require(signer.result() == (1, service.SIGNED), "early client did not obtain a proof")

        client = shared.queue_client(stack, args, listener, identity)
        last = shared.start_worker(stack, args, signer, identity, listener, echoes=8)
        shared.wait_accepted(listener, last)
        messages = tuple(f"armor-record-{i}\n".encode("ascii") for i in range(1, 8))
        for message in messages:
            shared.exchange(client, message)
        shared.finish_client(client, identity, last, previous=messages)
        require(signer.finish(failed=False) == {1: service.SIGNED, 2: service.SIGNED},
                "application record count changed the signer receipts")
        require(shared.socket_identity(listener) == initial and custody.record_bytes(state) == expected,
                "application checks changed listener or history")
    print("PASS early application close refused and eight ordered echoes verified", flush=True)


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    a, first, revoked, b, current = rollover.provision_pair(args, work, issuer)
    old, new, replacement = a["mldsa65"], b["mldsa65"], a["mldsa44"]
    a_state = custody.state_directory(work, "issuer-a-state")
    b_state = custody.state_directory(work, "issuer-b-state")
    before = strict.accept(args, old, issuer, custody.state_directory(work, "before"),
                           first, bootstrap=True)
    after = strict.accept(args, replacement, issuer, custody.state_directory(work, "after"),
                          revoked, bootstrap=True)
    other = strict.accept(args, new, issuer, custody.state_directory(work, "other"),
                          current, bootstrap=True)
    require(len({before, after, other}) == 3, "issuer records were indistinguishable")

    with ExitStack() as stack:
        listener = shared.create_listener(stack)
        original = shared.socket_identity(listener)
        client_a = shared.queue_client(stack, args, listener, old, retry=True)
        first_worker = connect(stack, args, listener, client_a, old, a_state, first,
                               bootstrap=True, echoes=3)
        shared.exchange(client_a, A_START)
        require(custody.record_bytes(a_state) == before, "wrong original issuer state")

        # B serves a new connection on the very same socket, after A's
        # signer has already exited. The old session must still echo.
        client_b = shared.queue_client(stack, args, listener, new)
        second_worker = connect(stack, args, listener, client_b, new, b_state, current,
                                bootstrap=True, echoes=2)
        shared.exchange(client_b, B_START)
        shared.exchange(client_a, A_AGAIN)
        require(shared.socket_identity(listener) == original and
                custody.record_bytes(b_state) == other, "switch to B changed listener or history")

        # A returning supervisor must reject the retired credential and
        # the stale list before selecting an eligible replacement. Keep
        # the next ClientHello in the listen queue throughout both refusals.
        third = shared.queue_client(stack, args, listener, replacement, retry=True)
        refuse_activation(args, old, a_state, revoked, after)
        refuse_activation(args, replacement, a_state, first, after)
        require(select.select([listener], [], [], 0)[0] and third.process.poll() is None,
                "refused candidates lost the queued client")
        third_worker = connect(stack, args, listener, third, replacement, a_state, revoked,
                               bootstrap=False, echoes=1)
        shared.finish_client(third, replacement, third_worker)
        shared.finish_client(client_b, new, second_worker, previous=(B_START,))
        shared.finish_client(client_a, old, first_worker, previous=(A_START, A_AGAIN))
        require(shared.socket_identity(listener) == original and
                not select.select([listener], [], [], 0)[0],
                "listener or queue changed after the second switch")
    require(custody.record_bytes(a_state) == after and custody.record_bytes(b_state) == other,
            "connection drain changed issuer state")
    print(f"PASS issuer={issuer} switches=2 retained_listener=true signed=3 "
          "retired_refusals=2 application_echoes=6 clean_closes=3", flush=True)
    if issuer == "mldsa65":
        record_limits(args, new, issuer, b_state, current, other)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(prefix="custody-continuity-", dir=custody.cache_directory()) as tmp:
        for issuer in peer.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody connection continuity ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
