#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check Linux signer configuration, recurring refresh and shutdown on a private FIFO."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_service_lifecycle as lifecycle
import armor_custody_service_storage as storage
import armor_custody_strict as strict

require = custody.require
ISSUER = "mldsa65"


def rejected_options(args, work, identity, first, second):
    """A configuration error must be reported even if key input never arrives."""
    cases = [
        (True, ("--refresh-interval-ms", "0"), True),
        (True, ("--refresh-interval-ms", "01"), True),
        (True, ("--refresh-interval-ms", "4294967296"), True),
        (True, ("--refresh-interval-ms", "+1"), True),
        (True, ("--refresh-interval-ms", "1", "--refresh-interval-ms", "2"), True),
        (True, ("--refresh-interval-ms", "1"), False),
        (False, ("--refresh-interval-ms", "1"), True),
        (True, ("--refresh-timeout-ms", "0"), True),
        (True, ("--refresh-timeout-ms", "01"), True),
        (True, ("--refresh-timeout-ms", "30001"), True),
        (True, ("--refresh-timeout-ms", "-1"), True),
        (True, ("--refresh-timeout-ms", "10", "--refresh-timeout-ms", "20"), True),
        (True, ("--refresh-timeout-ms", "10", "--refresh-interval-ms", "20"), True),
        (True, ("--refresh-timeout-ms", "10"), False),
        (False, ("--refresh-timeout-ms", "10"), True),
        (True, ("--refresh-interval-ms", "3000", "--refresh-timeout-ms", "10"), False),
    ]
    for index, (supervised, flags, refresh) in enumerate(cases):
        state = custody.state_directory(work, f"invalid-{index}")
        with ExitStack() as stack:
            sender, control = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(sender)
            stack.enter_context(control)
            prefix = ("--admit", control.fileno(), 1) if supervised else (control.fileno(),)
            command = custody.process_command(
                args.qemu, args.signer, *prefix, *flags, identity.scheme,
                identity.ca["der"], identity.leaf, "--crl", *first,
                "--bootstrap-crl-state", state,
            )
            if refresh:
                command.extend(("--refresh-crl", str(second[0]), str(second[1])))
            signer = batch.child(stack, command, (control.fileno(),), private=True)
            control.close()
            lifecycle.check_exit(signer, failed=True)
            require(not sender.recv(128) and not (state / custody.STATE_RECORD).exists(),
                    "invalid refresh configuration reached activation")
    print(f"PASS rejected_before_key={len(cases)}", flush=True)


def shutdown(args, work, identity, first, second, baseline, accepted, pending, *, supply):
    """Drain an already pending issuer decision even after the last worker cancels."""
    label = "accept" if supply else "fail"
    state = custody.state_directory(work, f"final-{label}")
    fifo = storage.make_fifo(work, f"final-{label}.der")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(fifo, first[1]), interval_ms=500,
        ))
        require(custody.record_bytes(state) == baseline, "unexpected initial issuer record")
        with os.fdopen(storage.open_fifo_writer(fifo), "wb", buffering=0) as writer:
            require(custody.record_bytes(state) == pending,
                    "background acquisition started without a pending record")
            peer = lifecycle.pin(stack, signer, 1)
            lifecycle.cancel(signer, peer, 1)
            signer.control.settimeout(3)
            require(not signer.control.recv(128) and signer.process.poll() is None,
                    "control did not close independently of stalled storage")
            if supply:
                storage.write_all(writer.fileno(), second[0].read_bytes())
        outcomes = signer.finish(failed=False, refresh_failed=not supply)
        require(outcomes == {1: service.CANCELLED}, "cancellation was not preserved")
    require(custody.record_bytes(state) == (accepted if supply else pending),
            "shutdown lost the pending or accepted decision")
    if not supply:
        strict.refuse_restart(args, identity, state, first, pending)
    require(strict.accept(args, identity, ISSUER, state, second) == accepted,
            "normal restart did not recover the expected list")
    print(f"PASS shutdown={label} cancelled=1 pending_before_read=true recovered=true", flush=True)


def recurring(args, work, identity, first, second, third, accepted, *, read_timeout_ms=None):
    """Run two independent traffic waves while alternating a single issuer reader."""
    state = custody.state_directory(work, "waves")
    current = strict.accept(args, identity, ISSUER, custody.state_directory(work, "latest"),
                            third, bootstrap=True)
    fifo = storage.make_fifo(work, "waves.der")
    interval_ms = 3000
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 4, refresh=(fifo, first[1]), interval_ms=interval_ms,
            refresh_timeout_ms=read_timeout_ms,
        ))
        released = None
        for source, record in ((second, accepted), (third, current)):
            with ExitStack() as wave:
                infos = [service.start_worker(wave, args, signer, identity) for _ in range(2)]
                held = [service.hold_worker(wave, args, info, identity, i) for i, info in enumerate(infos)]
                if released is None:
                    for relay, *_ in held:
                        relay.release()
                with os.fdopen(storage.open_fifo_writer(fifo, timeout=6), "wb", buffering=0) as writer:
                    if released is not None:
                        require(time.monotonic() - released >= interval_ms / 1000 - 0.01,
                                "the second update started before its interval")
                        for relay, *_ in held:
                            relay.release()
                    storage.assert_no_result(signer, "proof escaped a pending list update")
                    released = time.monotonic()
                    storage.write_all(writer.fileno(), source[0].read_bytes())
                for item in held:
                    batch.finish_retry(item, identity, success=True)
                outcomes = {signer.result() for _ in held}
                require(outcomes == {(info[0], service.SIGNED) for info in infos},
                        "unexpected overlapping worker results")
                require(custody.record_bytes(state) == record, "wrong signed update persisted")
        signer.finish(failed=False)
    require(strict.accept(args, identity, ISSUER, state, third) == current,
            "successor lost the latest accepted list")
    print(f"PASS two updates, four verified TLS retries and restart read_timeout_ms={read_timeout_ms}",
          flush=True)


def first_proof_after_timer(args, work, identity, first, second, accepted):
    """A completed idle acquisition already satisfies the first proof's requirement."""
    state = custody.state_directory(work, "idle-first")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=second, interval_ms=3000,
        ))
        deadline = time.monotonic() + 6
        while custody.record_bytes(state) != accepted:
            require(time.monotonic() < deadline, "idle update was not accepted")
            time.sleep(0.01)
        # The unchanged path would fail a second acquisition at the same number.
        lifecycle.tls_connection(stack, args, identity, signer, 1)
        signer.finish(failed=False)
    require(custody.record_bytes(state) == accepted, "first proof initiated a duplicate update")
    print("PASS first proof reused the completed idle update", flush=True)


def interrupted_update(args, work, identity, first, second, third, accepted):
    """Recover after the second timer fires while no TLS workers are present."""
    reference = custody.state_directory(work, "reference-interrupted")
    latest = strict.accept(args, identity, ISSUER, reference, third, bootstrap=True)
    stale_state = custody.state_directory(work, "reference-stale")
    strict.accept(args, identity, ISSUER, stale_state, second, bootstrap=True)
    pending = strict.refuse_refresh(args, identity, stale_state, second, (work / "missing", second[1]))
    require(pending != accepted, "second failed refresh did not leave a pending decision")
    fifo = storage.make_fifo(work, "interrupted.der")
    state = custody.state_directory(work, "interrupted")
    with service.AdmissionControl.start(args, identity, state, first, 1, refresh=(fifo, first[1]),
                                        interval_ms=1000) as signer:
        with os.fdopen(storage.open_fifo_writer(fifo), "wb", buffering=0) as writer:
            storage.write_all(writer.fileno(), second[0].read_bytes())
        # Observe the first accepted decision before the next acquisition.
        deadline = time.monotonic() + 4
        while custody.record_bytes(state) != accepted:
            require(time.monotonic() < deadline, "first issuer update did not commit")
            time.sleep(0.01)
        with os.fdopen(storage.open_fifo_writer(fifo), "wb", buffering=0):
            require(custody.record_bytes(state) == pending, "next update did not persist pending")
            child = signer.process
            child.kill()
            require(child.wait(timeout=4) == -signal.SIGKILL and
                    not child.stdout.read() and not child.stderr.read(),
                    "unexpected signer interruption receipt")
            signer.control.settimeout(2)
            require(not signer.control.recv(128), "unexpected result from idle service")
    require(custody.record_bytes(state) == pending, "interruption changed issuer history")
    strict.refuse_restart(args, identity, state, second, pending, checkpoint=accepted)
    require(strict.accept(args, identity, ISSUER, state, third, checkpoint=accepted) == latest,
            "newer list did not resolve the interrupted update")
    print("PASS two idle acquisitions, interrupted update and recovery with older checkpoint", flush=True)


def stop_before_due(args, work, identity, first, baseline):
    state = custody.state_directory(work, "unused")
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(
            args, identity, state, first, 1, refresh=(work / "unused-list", first[1]),
            interval_ms=60_000,
        ))
        peer = lifecycle.pin(stack, signer, 1)
        lifecycle.cancel(signer, peer, 1)
        signer.finish(failed=False, timeout=5)
    require(custody.record_bytes(state) == baseline, "shutdown started an unrequested update")
    print("PASS shutdown before first update leaves record unchanged", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="custody-schedule-", dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        identities, first, second, third = strict.provision(args.openssl, work, ISSUER)
        identity = identities["mldsa44"]  # remains eligible under all three lists
        rejected_options(args, work, identity, first, second)
        baseline, accepted, pending = storage.references(args, work, identity, first, second)
        stop_before_due(args, work, identity, first, baseline)
        first_proof_after_timer(args, work, identity, first, second, accepted)
        interrupted_update(args, work, identity, first, second, third, accepted)
        for supply in (False, True):
            shutdown(args, work, identity, first, second, baseline, accepted, pending, supply=supply)
        recurring(args, work, identity, first, second, third, accepted)
        # The second acquisition starts after the first read budget expired.
        timed = work / "timed"
        timed.mkdir(mode=0o700)
        recurring(args, timed, identity, first, second, third, accepted, read_timeout_ms=1500)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody schedule ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
