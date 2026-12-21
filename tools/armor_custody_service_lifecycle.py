#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check admission deadlines, supervisor shutdown and recovery with disposable Linux workers."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mldsa_server_interop as server

require = custody.require
ISSUER = "mldsa65"


def check_invalid(stack, args, identity, source, state, count):
    parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    stack.enter_context(parent)
    stack.enter_context(worker)
    command = custody.process_command(
        args.qemu, args.signer, "--admit", worker.fileno(), count, identity.scheme,
        identity.ca["der"], identity.leaf, "--crl", source[0], source[1],
        "--bootstrap-crl-state", state,
    )
    process = batch.child(stack, command, (worker.fileno(),), private=True)
    worker.close()
    # Keep stdin open and empty. Reading a credential would time out.
    check_exit(process, failed=True)
    require(not (state / custody.STATE_RECORD).exists(), "invalid count created state")


def check_exit(process, *, failed):
    require(process.wait(timeout=5) == int(failed) and not process.stdout.read() and
            process.stderr.read() == (b"armor_custody_signer: failed\n" if failed else b""),
            "unexpected worker exit or diagnostics")


def pin(stack, signer, ordinal):
    index, peer = signer.admit()
    stack.enter_context(peer)
    peer.settimeout(5)
    require(index == ordinal, "wrong selection owner")
    packet = peer.recv(128)
    require(len(packet) == 68 and packet[:2] == bytes((1, 1)), "missing one-shot READY")
    # Request a real registry pin in the announced public scope, alternating
    # the two supported transcript hash lengths. No proof is requested.
    length = 32 if ordinal % 2 else 48
    peer.sendall(bytes((1, 2)) + packet[2:] + bytes([length]))
    require(peer.recv(128) == bytes((1, 3, length)), "new selection was not pinned")
    return peer


def cancel(signer, peer, ordinal):
    peer.sendall(bytes((1, 6)))
    require(signer.result() == (ordinal, service.CANCELLED), "wrong cancellation receipt")
    require(not peer.recv(128), "cancelled endpoint stayed open")


def tls_connection(stack, args, identity, signer, ordinal):
    index, worker, address, _ = service.start_worker(stack, args, signer, identity)
    require(index == ordinal, "TLS worker received wrong ordinal")
    retry = ordinal % 2 == 0
    strict.strict_armor(args, address, identity, ISSUER, retry)
    expected = server.pass_line(identity.scheme, retry, "A", 0)
    batch.check_tls(worker, 0, (expected + "\n").encode("ascii"), b"")
    require(signer.result() == (ordinal, service.SIGNED), "wrong signed receipt")


def refill(args, work, identity, source, reference):
    state = custody.state_directory(work, "refill")
    with service.AdmissionControl.start(args, identity, state, source, 258) as signer:
        for first in range(1, 257, 8):
            with ExitStack() as stack:
                peers = [pin(stack, signer, i) for i in range(first, first + 8)]
                for ordinal, peer in enumerate(peers, first):
                    cancel(signer, peer, ordinal)
        with ExitStack() as stack:
            for ordinal in (257, 258):
                tls_connection(stack, args, identity, signer, ordinal)
        signer.finish(failed=False)
    require(custody.record_bytes(state) == reference, "refilling changed issuer state")


def deadlines(args, work, identity, source, reference):
    state = custody.state_directory(work, "delayed")
    idle_state = custody.state_directory(work, "idle")
    with ExitStack() as stack:
        before = time.monotonic()
        idle = stack.enter_context(service.AdmissionControl.start(args, identity, idle_state, source, 1))
        signer = stack.enter_context(service.AdmissionControl.start(args, identity, state, source, 10))
        started = time.monotonic()
        # Fill the pool. Leave the first pin idle, and cancel seven others.
        peers = [pin(stack, signer, i) for i in range(1, 9)]
        for i, peer in enumerate(peers[1:], 2):
            cancel(signer, peer, i)
        require(signer.result(timeout=14) == (1, service.FAILED), "missing pin timeout")
        require(time.monotonic() - started >= 9.99 and not peers[0].recv(128),
                "early timeout or unclosed idle endpoint")
        tls_connection(stack, args, identity, signer, 9)

        # No request at all must expire. The other signer has recent work
        # and may accept its last connection after its startup budget.
        idle.control.settimeout(30)
        require(not idle.control.recv(128) and time.monotonic() - before >= 29.99,
                "idle supervisor did not expire at the expected deadline")
        check_exit(idle.process, failed=True)
        time.sleep(max(0, started + 30.2 - time.monotonic()))
        tls_connection(stack, args, identity, signer, 10)
        signer.finish(failed=True)  # first selection expired
    require(custody.record_bytes(state) == custody.record_bytes(idle_state) == reference,
            "deadline changed the issuer record")
    require(strict.accept(args, identity, ISSUER, state, source) == reference,
            "issuer state unavailable after deadline")


def supervisor_close(args, work, identity, source, reference):
    state = custody.state_directory(work, "disconnect")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(args, identity, state, source, 2))
        info = service.start_worker(stack, args, signer, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        signer.control.close()  # no second admission, allow the accepted slot to drain
        held[0].release()
        batch.finish_retry(held, identity, success=True)
        check_exit(signer.process, failed=True)
    require(custody.record_bytes(state) == reference, "disconnect changed issuer history")
    require(strict.accept(args, identity, ISSUER, state, source) == reference,
            "issuer store was not released after supervisor shutdown")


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
    with tempfile.TemporaryDirectory(prefix="custody-service-time-", dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        identities, source, _, _ = strict.provision(args.openssl, work, ISSUER)
        identity = identities[ISSUER]
        for count in ("0", "01", "65536"):
            with ExitStack() as stack:
                state = custody.state_directory(work, "invalid-" + count)
                check_invalid(stack, args, identity, source, state, count)
        print("PASS three invalid counts rejected before private input", flush=True)
        reference = strict.accept(args, identity, ISSUER, custody.state_directory(work, "control"),
                                  source, bootstrap=True)
        supervisor_close(args, work, identity, source, reference)
        print("PASS supervisor disconnect, drain and restart", flush=True)
        refill(args, work, identity, source, reference)
        print("PASS 32 waves of 8 pinned cancellations and 2 fresh TLS sessions", flush=True)
        deadlines(args, work, identity, source, reference)
        print("PASS 7 cancellations, idle endpoint and supervisor expiry, 2 fresh TLS sessions and restart",
              flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service lifecycle ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
