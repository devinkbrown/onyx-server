#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pause public issuer acknowledgements between two real local Zig processes."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import select
import socket
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_recovery as recovery
import armor_custody_service as service
import armor_custody_service_storage as storage
from armor_custody_service_witness import spawn_witness, witness_exit
import armor_custody_strict as strict

require = custody.require
ISSUER = "mldsa65"
FRAME_SIZE = 12 + service.CHECKPOINT_SIZE


def pair(stack):
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    return stack.enter_context(left), stack.enter_context(right)


def message(channel, tag, ordinal, state):
    packet = service.recv_packet(channel, FRAME_SIZE, 8)
    require(packet == tag + ordinal.to_bytes(8, "big") + state,
            "issuer exchange did not match the expected step and exact state")
    return packet


def forward(channel, packet):
    require(channel.send(packet) == FRAME_SIZE, "short issuer message")


def recover(args, identity, primary, retained, second, accepted):
    # Use the retained decision directly, without an offline checkpoint capture.
    with ExitStack() as stack:
        child, channel = spawn_witness(stack, args, identity.ca["der"], retained)
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, primary, second, 1, bootstrap=False, witness=channel,
        ))
        require(channel.fileno() == -1, "supervisor retained the witness endpoint")
        worker = service.start_worker(stack, args, signer, identity)
        service.direct_echo(args, identity, worker)
        require(signer.finish(failed=False) == {1: service.SIGNED}, "recovered service did not sign")
        witness_exit(child, success=True)
    require(custody.record_bytes(primary) == custody.record_bytes(retained) == accepted,
            "recovery did not bring both records to the verified update")


def activate(stack, args, identity, primary, first, second, baseline, upstream, case):
    signer_end, downstream = pair(stack)
    control, worker_end = pair(stack)
    command = service._signer_command(
        args, identity, worker_end.fileno(), 1, primary, first, bootstrap=False,
        checkpoint=None, refresh=None if case == "idle_loss" else second,
        schedule=("--refresh-timeout-ms", 1500) if case == "timeout" else (),
        witness=signer_end,
    )
    proc = batch.child(stack, command, (worker_end.fileno(), signer_end.fileno()), private=True)
    worker_end.close()
    signer_end.close()
    proc.stdin.write(identity.key)
    proc.stdin.close()
    forward(downstream, message(upstream, b"WH01", 0, baseline))
    previous_ack = None
    for ordinal in (1, 2):
        forward(upstream, message(downstream, b"WP01", ordinal, baseline))
        ack = message(upstream, b"WA01", ordinal, baseline)
        require(not select.select([control], [], [], 0.03)[0],
                "signer activated before startup retention completed")
        if case == "duplicate_startup" and ordinal == 2:
            # Both records are identical. Only the ordinal distinguishes them.
            forward(downstream, previous_ack)
            control.settimeout(5)
            require(control.recvmsg(9, 0)[:3] == (b"", [], 0),
                    "duplicate acknowledgement allowed activation")
            require(proc.wait(timeout=5) == 1 and proc.stdout.read() == b"" and
                    proc.stderr.read() == b"armor_custody_signer: failed\n",
                    "duplicate acknowledgement did not cause a controlled refusal")
            return None, downstream
        forward(downstream, ack)
        previous_ack = ack
    return service.AdmissionControl(proc, control, 1, service.recv_activation(control, 1)), downstream


def duplicate_startup(args, work, identity, first, second, baseline, accepted):
    primary = recovery.restored_state(work, "duplicate-primary", baseline)
    retained = recovery.restored_state(work, "duplicate-retained", baseline)
    with ExitStack() as stack:
        child, upstream = spawn_witness(stack, args, identity.ca["der"], retained)
        controller, _ = activate(stack, args, identity, primary, first, second,
                                 baseline, upstream, "duplicate_startup")
        require(controller is None, "unexpected activation")
        upstream.close()
        witness_exit(child, success=False)
    require(custody.record_bytes(primary) == custody.record_bytes(retained) == baseline,
            "startup refusal changed the accepted record")
    recover(args, identity, primary, retained, second, accepted)
    print("PASS case=duplicate_startup activated=0 final_tls=verified both_current=true", flush=True)


def exercise(args, work, identity, first, second, baseline, pending, accepted, case):
    primary = recovery.restored_state(work, case + "-primary", baseline)
    retained = recovery.restored_state(work, case + "-retained", baseline)
    local_expected = remote_expected = baseline

    with ExitStack() as stack:
        child, upstream = spawn_witness(stack, args, identity.ca["der"], retained)
        controller, downstream = activate(stack, args, identity, primary, first, second,
                                          baseline, upstream, case)
        info = service.start_worker(stack, args, controller, identity)
        held = service.hold_worker(stack, args, info, identity, 0)
        if case == "idle_loss":
            # Drop an idle connection with a pinned retry and no pending update.
            downstream.close()
            upstream.close()
        started = time.monotonic()
        held[0].release()

        if case != "idle_loss":
            proposal = message(downstream, b"WP01", 3, pending)
            require(custody.record_bytes(primary) == custody.record_bytes(retained) == baseline,
                    "an issuer store changed before the first proposal arrived")
            if case == "witness_write":
                retained.chmod(0o750)
                try:
                    forward(upstream, proposal)
                    witness_exit(child, success=False)
                    require(not upstream.recv(FRAME_SIZE), "failed retained write was acknowledged")
                finally:
                    retained.chmod(0o700)
                downstream.close()
            else:
                forward(upstream, proposal)
                ack = message(upstream, b"WA01", 3, pending)
                remote_expected = pending
                require(custody.record_bytes(primary) == baseline and
                        custody.record_bytes(retained) == pending,
                        "pending decision was not durable at the independent owner first")
                storage.assert_no_result(controller, "pending acknowledgement was still held")
                if case == "lost_pending":
                    downstream.close()
                elif case != "timeout":
                    forward(downstream, ack)
                    proposal = message(downstream, b"WP01", 4, accepted)
                    local_expected = pending
                    require(custody.record_bytes(primary) == pending,
                            "local pending record was not installed before acquisition")
                    forward(upstream, proposal)
                    final_ack = message(upstream, b"WA01", 4, accepted)
                    remote_expected = accepted
                    require(custody.record_bytes(primary) == pending and
                            custody.record_bytes(retained) == accepted,
                            "accepted list was not durable at the independent owner first")
                    storage.assert_no_result(controller, "accepted decision was still held")
                    if case == "lost_accepted":
                        downstream.close()
                    elif case == "local_write":
                        primary.chmod(0o750)
                        try:
                            forward(downstream, final_ack)
                            require(controller.result(timeout=5) == (1, service.FAILED),
                                    "failed local write permitted signing")
                        finally:
                            primary.chmod(0o700)
                    elif case == "stale_ack":
                        forward(downstream, ack)
                    else:
                        require(case in ("control", "lost_finish"), "unknown retention case")
                        local_expected = accepted
                        forward(downstream, final_ack)

        success = case in ("control", "lost_finish")
        if case != "local_write":
            expected = service.SIGNED if success else service.FAILED
            require(controller.result(timeout=4) == (1, expected),
                    "receipt did not match the retention decision")
        if case == "timeout":
            require(1.3 <= time.monotonic() - started < 4.0,
                    "witness wait did not honor the 1500 ms refresh budget")
        batch.finish_retry(held, identity, success=success)
        if success:
            forward(upstream, message(downstream, b"WF01", 5, accepted))
            done = message(upstream, b"WD01", 5, accepted)
            if case == "lost_finish":
                # The completed TLS exchange and signed worker receipt stand.
                # Only the signer process should report a failed shutdown.
                downstream.close()
            else:
                forward(downstream, done)
        else:
            upstream.close()
        if case == "lost_finish":
            require(controller.process.wait(timeout=5) == 1 and
                    controller.process.stdout.read() == b"" and
                    controller.process.stderr.read() == b"armor_custody_signer: failed\n" and
                    controller.control.recvmsg(9, 0)[:3] == (b"", [], 0),
                    "lost shutdown acknowledgement did not fail only the signer process")
        else:
            controller.finish(failed=not success)
        if case != "witness_write":
            witness_exit(child, success=success)

    require(custody.record_bytes(primary) == local_expected and
            custody.record_bytes(retained) == remote_expected,
            "unexpected record after signer or witness exit")
    if case != "control":
        recover(args, identity, primary, retained, second, accepted)
    print(f"PASS case={case} original_signed={int(success)} final_tls=verified both_current=true",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("signer", "server", "witness", "armor"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(dir=custody.cache_directory(), prefix="custody-acks-") as tmp:
        work = Path(tmp)
        identities, first, second, _ = strict.provision(args.openssl, work, ISSUER)
        identity = identities[ISSUER]
        baseline = strict.accept(args, identity, ISSUER, custody.state_directory(work, "old"),
                                 first, bootstrap=True)
        accepted = strict.accept(args, identity, ISSUER, custody.state_directory(work, "new"),
                                 second, bootstrap=True)
        # The requested higher minimum and the pending flag precede acquisition.
        body = baseline[:5] + b"\x03" + second[1].to_bytes(20, "big") + baseline[26:-32]
        pending = body + hashlib.sha256(body).digest()
        duplicate_startup(args, work, identity, first, second, baseline, accepted)
        for case in ("control", "idle_loss", "lost_pending", "lost_accepted", "stale_ack",
                     "witness_write", "local_write", "timeout", "lost_finish"):
            exercise(args, work, identity, first, second, baseline, pending, accepted, case)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL witness acknowledgement test ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
