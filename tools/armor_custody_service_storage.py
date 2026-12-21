#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise bounded Armor signer work while a local CRL refresh is stalled."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import select
import stat
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_service_lifecycle as lifecycle
import armor_custody_strict as strict
import armor_mldsa_client_interop as trace
import armor_mldsa_server_interop as server

require = custody.require
ISSUER = "mldsa65"
FIFO_OPEN_TIMEOUT = 5.0
CANCEL_LATENCY_MAX_MS = 1000


def open_fifo_writer(path: Path, *, timeout: float = FIFO_OPEN_TIMEOUT) -> int:
    """Open a ready 0600 FIFO writer, retrying ENXIO to a monotonic deadline."""
    require(isinstance(path, Path), "FIFO path must be a pathlib Path")
    require(0 < timeout <= 30, "FIFO rendezvous timeout is out of range")
    info = path.lstat()
    require(stat.S_ISFIFO(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600,
            "refresh rendezvous is not a private FIFO")

    deadline = time.monotonic() + timeout
    flags = os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    while True:
        try:
            return os.open(path, flags)
        except OSError as exc:
            if exc.errno != errno.ENXIO:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise custody.HarnessFailure("timed out waiting for the CRL FIFO reader") from None
            time.sleep(min(0.01, remaining))


def make_fifo(work: Path, name: str) -> Path:
    path = work / name
    os.mkfifo(path, 0o600)
    mode = stat.S_IMODE(path.lstat().st_mode)
    require(mode == 0o600, "CRL FIFO did not retain mode 0600")
    return path


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    deadline = time.monotonic() + 2.0
    while view:
        try:
            written = os.write(fd, view)
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "CRL FIFO write deadline expired")
            _, writable, _ = select.select([], [fd], [], remaining)
            require(writable, "CRL FIFO writer did not become writable")
            continue
        require(written > 0, "CRL FIFO accepted a zero-length write")
        view = view[written:]


def assert_no_result(signer: service.AdmissionControl, message: str) -> None:
    readable, _, _ = select.select([signer.control], [], [], 0.05)
    require(not readable, message)


def cancel_promptly(signer: service.AdmissionControl, peer, ordinal: int) -> int:
    started_ns = time.monotonic_ns()
    lifecycle.cancel(signer, peer, ordinal)
    elapsed_ms = (time.monotonic_ns() - started_ns) // 1_000_000
    require(elapsed_ms <= CANCEL_LATENCY_MAX_MS,
            f"cancel {ordinal} waited behind the blocked storage refresh")
    return int(elapsed_ms)


def references(args, work: Path, identity, first, second):
    baseline_state = custody.state_directory(work, "reference-baseline")
    baseline = strict.accept(args, identity, ISSUER, baseline_state, first, bootstrap=True)

    success_state = custody.state_directory(work, "reference-success")
    strict.accept(args, identity, ISSUER, success_state, first, bootstrap=True)
    accepted = strict.accept(args, identity, ISSUER, success_state, second)

    pending_state = custody.state_directory(work, "reference-pending")
    strict.accept(args, identity, ISSUER, pending_state, first, bootstrap=True)
    missing = work / "missing-refresh.crl"
    require(not missing.exists(), "reference refresh path unexpectedly exists")
    failed_refresh = (missing, first[1])
    pending = strict.refuse_refresh(args, identity, pending_state, first, failed_refresh)
    strict.refuse_restart(args, identity, pending_state, first, pending)
    recovered = strict.accept(args, identity, ISSUER, pending_state, second)
    require(recovered == accepted, "valid CRL recovery did not match the accepted-state reference")
    return baseline, accepted, pending


def timeout_and_recovery(args, work: Path, identity, first, second, baseline, accepted, pending) -> None:
    state = custody.state_directory(work, "stalled-refresh")
    fifo = make_fifo(work, "stalled-refresh.crl")
    refresh = (fifo, first[1])
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(args, identity, state, first, 10, refresh=refresh))
        require(custody.record_bytes(state) == baseline, "startup did not retain its initial CRL record")

        info1 = service.start_worker(stack, args, signer, identity)
        held1 = service.hold_worker(stack, args, info1, identity, 0)
        first_started = time.monotonic()
        held1[0].release()

        writer = stack.enter_context(os.fdopen(open_fifo_writer(fifo), "wb", buffering=0))
        require(custody.record_bytes(state) == pending,
                "refresh pending state was not persisted before a proof response")
        require(info1[1].poll() is None and held1[2].poll() is None,
                "first TLS worker exited before the stalled refresh was released")
        assert_no_result(signer, "stalled signer sent a result before refresh completion")

        peers = {ordinal: lifecycle.pin(stack, signer, ordinal) for ordinal in range(2, 9)}
        cancel_ms = [cancel_promptly(signer, peers[2], 2)]

        peer9 = lifecycle.pin(stack, signer, 9)
        cancel_ms.append(cancel_promptly(signer, peer9, 9))
        for ordinal in range(3, 9):
            cancel_ms.append(cancel_promptly(signer, peers[ordinal], ordinal))

        # Start a second handshake on a staggered lease. Release its retry
        # while the first worker and the storage reader are both still live.
        time.sleep(max(0, first_started + 4 - time.monotonic()))
        info10 = service.start_worker(stack, args, signer, identity)
        held10 = service.hold_worker(stack, args, info10, identity, 1)
        ten_pinned = time.monotonic()
        held10[0].release()
        assert_no_result(signer, "premature completion during the stalled refresh")
        require(info1[1].poll() is None and info10[1].poll() is None,
                "staggered TLS selections did not overlap")

        timeout_result = signer.result(timeout=12)
        timeout_ms = int((time.monotonic() - first_started) * 1000)
        require(timeout_result == (1, service.FAILED), "first worker did not expire on its own lease")
        require(8_000 <= timeout_ms <= 13_000,
                "first proof deadline did not remain near its original ten-second lease")
        batch.finish_retry(held1, identity, success=False)

        require(info10[1].poll() is None and held10[2].poll() is None,
                "original deadline also expired the newer connection")
        assert_no_result(signer, "fresh worker received a result before CRL recovery")
        write_all(writer.fileno(), second[0].read_bytes())
        writer.close()
        batch.finish_retry(held10, identity, success=True)
        result10 = signer.result(timeout=8)
        fresh_lease_ms = int((time.monotonic() - ten_pinned) * 1000)
        require(result10 == (10, service.SIGNED), "fresh worker did not sign after valid CRL recovery")
        require(fresh_lease_ms < 8_000, "fresh worker outlived its independent signing lease")
        outcomes = signer.finish(failed=True)
        expected = {ordinal: service.CANCELLED for ordinal in range(2, 10)}
        expected.update({1: service.FAILED, 10: service.SIGNED})
        require(outcomes == expected, "stalled refresh did not preserve all ten exact worker outcomes")

    require(custody.record_bytes(state) == accepted,
            "valid CRL refresh did not install the accepted issuer record")
    max_cancel_ms = max(cancel_ms, default=0)
    print(
        f"PASS storage_refresh case=timeout_drain workers=10 cancel_count=8 "
        f"cancel_ms_max={max_cancel_ms} first_failed_ms={timeout_ms} "
        f"fresh10_ms={fresh_lease_ms} record=accepted",
        flush=True,
    )


def failed_refresh(args, work: Path, identity, first, second, baseline, accepted, pending) -> None:
    state = custody.state_directory(work, "failed-refresh")
    fifo = make_fifo(work, "failed-refresh.crl")
    refresh = (fifo, first[1])
    with ExitStack() as stack:
        signer = stack.enter_context(service.AdmissionControl.start(args, identity, state, first, 3, refresh=refresh))
        require(custody.record_bytes(state) == baseline, "failed-refresh service changed its initial record")

        workers = [service.start_worker(stack, args, signer, identity) for _ in range(2)]
        held = [service.hold_worker(stack, args, info, identity, index) for index, info in enumerate(workers)]
        for relay, *_ in held:
            relay.release()

        writer = stack.enter_context(os.fdopen(open_fifo_writer(fifo), "wb", buffering=0))
        require(custody.record_bytes(state) == pending,
                "concurrent refresh did not persist its pending state before proof")
        time.sleep(0.05)
        assert_no_result(signer, "pending proof workers received an early result")
        require(all(info[1].poll() is None for info in workers) and
                all(item[2].poll() is None for item in held),
                "a held digest worker exited before CRL acquisition completed")

        writer.close()
        results = {signer.result(timeout=8), signer.result(timeout=8)}
        require(results == {(workers[0][0], service.FAILED), (workers[1][0], service.FAILED)},
                "empty CRL did not fail both outstanding proof workers")
        for item in held:
            batch.finish_retry(item, identity, success=False)

        late = service.start_worker(stack, args, signer, identity)
        service.no_authentication_flight(args, identity, late)
        require(signer.result(timeout=8) == (late[0], service.FAILED),
                "late TLS admission escaped the failed refresh latch")
        outcomes = signer.finish(failed=True)
        expected = {info[0]: service.FAILED for info in workers}
        expected[late[0]] = service.FAILED
        require(outcomes == expected,
                "failed refresh result set was not exact")

    saved = custody.record_bytes(state)
    require(saved == pending, "failed refresh changed the pending issuer record")
    strict.refuse_restart(args, identity, state, first, saved)
    recovered = strict.accept(args, identity, ISSUER, state, second)
    require(recovered == accepted, "strict recovery did not match the accepted CRL reference")
    print("PASS storage_refresh case=empty workers=3 released_retries=2 failed=3 "
          "late_tls=refused restart=refused recovery=accepted", flush=True)


def inherited_timeout(args, work, identity, first, second, accepted):
    """The old single-worker endpoint must close before a stalled refresh joins."""
    state = custody.state_directory(work, "inherited")
    fifo = make_fifo(work, "inherited.der")
    with ExitStack() as stack:
        left, right = batch.endpoint_pairs(stack, 1)
        command = batch.signer_args(args, identity, state, first, left, (fifo, first[1]))
        signer = batch.child(stack, command, (left[0].fileno(),), private=True)
        left[0].close()
        signer.stdin.write(identity.key)
        signer.stdin.close()

        # Keep a duplicate of the TLS endpoint solely to observe peer EOF.
        # The TLS process has an independent timeout, so its exit alone is
        # insufficient evidence that the signer closed its end.
        peer = right[0]
        command = custody.process_command(args.qemu, args.server, peer.fileno(), identity.scheme,
                                          identity.ca["der"], identity.leaf)
        worker = batch.child(stack, command, (peer.fileno(),))
        address, _ = custody.wait_for_listening(worker)
        command = server.openssl_client_args(args.openssl, address, identity.ca["cert"],
                                             server.SUITES[1], False)
        start = time.monotonic()
        client = batch.child(stack, command, peer=True)
        with os.fdopen(open_fifo_writer(fifo), "wb", buffering=0) as writer:
            watch = select.poll()
            watch.register(peer.fileno(), select.POLLHUP)
            events = watch.poll(14_000)
            require(len(events) == 1 and events[0][1] & select.POLLHUP and
                    time.monotonic() - start >= 9.99,
                    "inherited channel did not close at lease expiry")
            require(signer.poll() is None, "refresh transaction was abandoned")
            output, _ = client.communicate(timeout=4)
            require(client.returncode == 1, "expected a refused handshake")
            for kind in (b"Certificate", b"CertificateVerify", b"Finished"):
                require(not trace.handshake_blocks(output, b"<<<", kind),
                        "authentication flight on expired selection")
            batch.check_tls(worker, 1, b"", b"armor_custody_server: InternalError\n")
            write_all(writer.fileno(), second[0].read_bytes())
        lifecycle.check_exit(signer, failed=True)
    require(custody.record_bytes(state) == accepted,
            "expired selection interrupted the issuer update")
    print("PASS inherited channel closed before storage resumed and issuer update completed", flush=True)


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

    with tempfile.TemporaryDirectory(prefix="custody-service-storage-", dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        identities, first, second, _ = strict.provision(args.openssl, work, ISSUER)
        identity = identities[ISSUER]
        baseline, accepted, pending = references(args, work, identity, first, second)
        timeout_and_recovery(args, work, identity, first, second, baseline, accepted, pending)
        failed_refresh(args, work, identity, first, second, baseline, accepted, pending)
        inherited_timeout(args, work, identity, first, second, accepted)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service storage ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
