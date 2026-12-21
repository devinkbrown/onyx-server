#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise inherited loopback listeners across Armor custody worker failures.

    python3 -B tools/armor_custody_service_listener.py \
      --signer .zig-cache/rmap-custody-interval/debug/signer \
      --server .zig-cache/rmap-custody-listener-final/debug/server \
      --armor .zig-cache/rmap-verified-path/debug/bin/armor \
      --openssl .zig-cache/rmap-ossl4/openssl-4.1.1/apps/openssl [--qemu QEMU]

The supervisor owns each nonblocking loopback socket across worker attempts.
All credentials, CRLs, state records and connections are local test fixtures.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_listener as inherited
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mldsa_server_interop as peer

require = custody.require
ISSUER = "mldsa65"
CLI_TIMEOUT = 5
WORKER_TIMEOUT = 8


def listener_port(listener: socket.socket) -> int:
    address = listener.getsockname()
    require(address[0] == "127.0.0.1" and 1 <= address[1] <= 65535,
            "supervisor listener was not an IPv4 loopback socket")
    return address[1]


def backlog_ready(listener: socket.socket, expected: bool, label: str) -> None:
    ready, _, _ = select.select([listener], [], [], 0)
    require((listener in ready) == expected, label)


def exact_exit(process: subprocess.Popen[bytes], *, status: int, stdout: bytes,
               stderr: bytes, timeout: float, label: str) -> None:
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise custody.HarnessFailure(label) from None
    require(process.returncode == status and out == stdout and err == stderr, label)


def ready_packet(identity) -> bytes:
    scheme = {"mldsa44": b"\x09\x04", "mldsa65": b"\x09\x05", "mldsa87": b"\x09\x06"}[identity.scheme]
    leaf = hashlib.sha256(identity.leaf.read_bytes()).digest()
    issuer = hashlib.sha256(identity.ca["der"].read_bytes()).digest()
    return b"\x01\x01" + scheme + leaf + issuer


def mismatched_worker(stack: ExitStack, args, service_control: service.AdmissionControl,
                      listener: socket.socket, identity, *, leaf: Path):
    """Present a different public leaf to the worker before it can accept."""
    ordinal, endpoint = service_control.admit()
    try:
        command = custody.process_command(
            args.qemu, args.server, endpoint.fileno(), identity.scheme,
            identity.ca["der"], leaf, "--listener", listener.fileno(), listener_port(listener),
        )
        worker = batch.child(stack, command, (endpoint.fileno(), listener.fileno()))
    finally:
        endpoint.close()
    return ordinal, worker


def fixture_worker(stack: ExitStack, args, identity, listener: socket.socket):
    """Start an independent listener worker with a public fake READY peer."""
    signer_peer, signer_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    stack.enter_context(signer_peer)
    try:
        command = custody.process_command(
            args.qemu, args.server, signer_child.fileno(), identity.scheme,
            identity.ca["der"], identity.leaf, "--listener", listener.fileno(), listener_port(listener),
        )
        worker = batch.child(stack, command, (signer_child.fileno(), listener.fileno()))
    finally:
        signer_child.close()
    signer_peer.sendall(ready_packet(identity))
    address, listening = custody.wait_for_listening(worker)
    require(address == f"127.0.0.1:{listener_port(listener)}",
            "fixture worker did not report the inherited listener")
    return worker, signer_peer, listening


def parse_refusal(stack: ExitStack, args, identity, listener: socket.socket,
                  signer_fd: int, listener_values: tuple[str, ...],
                  expected_error: str, label: str) -> None:
    before = os.get_blocking(listener.fileno())
    command = custody.process_command(
        args.qemu, args.server, signer_fd, identity.scheme, identity.ca["der"], identity.leaf,
    )
    command.extend(("--listener", *listener_values))
    process = batch.child(stack, command, (signer_fd, listener.fileno()))
    exact_exit(
        process,
        status=1,
        stdout=b"",
        stderr=f"armor_custody_server: {expected_error}\n".encode("ascii"),
        timeout=CLI_TIMEOUT,
        label=f"{label}: refusal was not exact and pre-readiness",
    )
    require(os.get_blocking(listener.fileno()) is before,
            f"{label}: worker changed shared listener flags")


def socket_refusal(stack: ExitStack, args, identity, listener: socket.socket,
                   listener_values: tuple[str, str], expected_error: str, label: str) -> None:
    """Satisfy the public READY exchange, then test inherited-socket adoption."""
    before = fcntl.fcntl(listener.fileno(), fcntl.F_GETFL)
    signer_peer, signer_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        command = custody.process_command(
            args.qemu, args.server, signer_child.fileno(), identity.scheme,
            identity.ca["der"], identity.leaf,
        )
        command.extend(("--listener", *listener_values))
        fds = (signer_child.fileno(), listener.fileno())
        process = batch.child(stack, command, fds)
        signer_child.close()
        signer_peer.sendall(ready_packet(identity))
        exact_exit(
            process,
            status=1,
            stdout=b"",
            stderr=f"armor_custody_server: {expected_error}\n".encode("ascii"),
            timeout=CLI_TIMEOUT,
            label=f"{label}: socket refusal was not exact and pre-readiness",
        )
        # A prepared identity receives exactly one CANCEL on adoption failure.
        signer_peer.settimeout(0.2)
        packet = signer_peer.recv(16)
        require(packet == b"\x01\x06", f"{label}: refusal did not cancel its prepared identity")
        require(signer_peer.recv(16) == b"", f"{label}: unexpected packet after cancellation")
        require(fcntl.fcntl(listener.fileno(), fcntl.F_GETFL) == before,
                f"{label}: worker changed shared listener flags")
    finally:
        signer_peer.close()
        signer_child.close()


def invalid_cli(stack: ExitStack, args, identity, listener: socket.socket) -> int:
    """Reject malformed listener arguments without touching the shared socket."""
    before = os.get_blocking(listener.fileno())
    require(before is False, "supervisor listener was not nonblocking")
    port = listener_port(listener)
    passed = 0

    signer_peer, signer_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with signer_peer, signer_child:
        signer_fd = signer_child.fileno()

        for text in ("", "0", "1", "2", "-1", "+3", "03", "3x", "2147483648"):
            parse_refusal(
                stack, args, identity, listener, signer_fd, (text, str(port)),
                "InvalidArguments", "malformed descriptor",
            )
            passed += 1
        for text in ("", "0", "01", "65536", "-1", "+1", "1x"):
            parse_refusal(
                stack, args, identity, listener, signer_fd, (str(listener.fileno()), text),
                "InvalidArguments", "malformed port",
            )
            passed += 1

        address = (str(listener.fileno()), str(port))
        for values in ((), address[:1], (*address, "--listener", *address),
                       (*address, "--echo-count"), (*address, "--echo-count", "2", "tail")):
            parse_refusal(
                stack, args, identity, listener, signer_fd, values,
                "InvalidArguments", "incomplete or duplicate listener option",
            )
            passed += 1
        for text in ("", "0", "02", "9", "+1", "1x", "256"):
            parse_refusal(
                stack, args, identity, listener, signer_fd, (*address, "--echo-count", text),
                "InvalidArguments", "malformed echo count",
            )
            passed += 1

        # The signer endpoint is a valid positional FD, but reusing it for the
        # listener is an argument error. No signer process participates here.
        parse_refusal(
            stack, args, identity, listener, signer_fd,
            (str(signer_fd), str(port)), "InvalidArguments", "listener aliases signer FD",
        )
        passed += 1

        # A canonical, in-range but closed descriptor gets past parsing and is
        # refused by the inherited-socket validator.
        socket_refusal(
            stack, args, identity, listener,
            ("2147483647", str(port)), "InvalidInheritedListener", "closed listener FD",
        )
        passed += 1

        wrong_port = port % 65535 + 1
        socket_refusal(
            stack, args, identity, listener,
            (str(listener.fileno()), str(wrong_port)), "InvalidInheritedListener", "wrong listener port",
        )
        passed += 1

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bound_only:
            bound_only.bind(("127.0.0.1", 0))
            bound_only.setblocking(False)
            socket_refusal(
                stack, args, identity, bound_only,
                (str(bound_only.fileno()), str(bound_only.getsockname()[1])),
                "InvalidInheritedListener", "bound non-listening TCP socket",
            )
            passed += 1

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            datagram.bind(("127.0.0.1", 0))
            datagram.setblocking(False)
            socket_refusal(
                stack, args, identity, datagram,
                (str(datagram.fileno()), str(datagram.getsockname()[1])),
                "InvalidInheritedListener", "wrong listener socket type",
            )
            passed += 1

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other_loopback:
            other_loopback.bind(("127.0.0.2", 0))
            other_loopback.listen(1)
            other_loopback.setblocking(False)
            socket_refusal(
                stack, args, identity, other_loopback,
                (str(other_loopback.fileno()), str(other_loopback.getsockname()[1])),
                "InvalidInheritedListener", "listener bound outside 127.0.0.1",
            )
            passed += 1

        # A valid socket with the wrong status flags must stay blocking after
        # refusal; the child may not repair a shared open-file description.
        listener.setblocking(True)
        socket_refusal(
            stack, args, identity, listener,
            (str(listener.fileno()), str(port)), "InvalidInheritedListener", "blocking listener",
        )
        require(os.get_blocking(listener.fileno()) is True,
                "worker changed the supervisor listener's blocking flag")
        passed += 1
        listener.setblocking(False)

        # The parent still holds signer_child. Even an empty packet is unexpected.
        require(not select.select([signer_peer], [], [], 0)[0],
                "parse-level refusal contacted a signer endpoint")
    require(os.get_blocking(listener.fileno()) is before,
            "invalid command changed the supervisor listener flags")
    backlog_ready(listener, False, "invalid command disturbed an empty listener backlog")
    return passed


def queued_recovery(args, identity, wrong_identity, state: Path,
                    source, expected_record: bytes) -> None:
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        flags = os.get_blocking(listener.fileno())
        require(flags is False, "inherited listener was not nonblocking")
        invalid_count = invalid_cli(stack, args, identity, listener)
        require(custody.record_bytes(state) == expected_record,
                "parse-level listener refusals changed the issuer record")

        client = inherited.queue_client(stack, args, listener, identity, retry=False)
        backlog_ready(listener, True, "queued TLS client was absent before candidate startup")
        with service.AdmissionControl.start(
            args, identity, state, source, 2, bootstrap=False,
        ) as signer:
            failed_ordinal, failed = mismatched_worker(
                stack, args, signer, listener, identity, leaf=wrong_identity.leaf,
            )
            exact_exit(
                failed,
                status=1,
                stdout=b"",
                stderr=b"armor_custody_server: IdentityMismatch\n",
                timeout=WORKER_TIMEOUT,
                label="mismatched signer and public leaf did not fail before readiness",
            )
            require(signer.result() == (failed_ordinal, service.FAILED),
                    "mismatched worker did not return its exact signer failure")
            require(os.get_blocking(listener.fileno()) is flags,
                    "failed candidate changed shared listener flags")
            backlog_ready(listener, True, "failed candidate removed the queued TLS client")
            require(custody.record_bytes(state) == expected_record,
                    "failed candidate changed the retained issuer record")

            info = inherited.start_worker(stack, args, signer, identity, listener)
            inherited.wait_accepted(listener, info, timeout=5)
            inherited.finish_client(client, identity, info)
            require(signer.result() == (info[0], service.SIGNED),
                    "recovery worker did not return one signed result")
            outcomes = signer.finish(failed=True)
            require(outcomes == {failed_ordinal: service.FAILED, info[0]: service.SIGNED},
                    "queued recovery result set was not exact")

        require(os.get_blocking(listener.fileno()) is flags,
                "successful worker changed shared listener flags")
        require(custody.record_bytes(state) == expected_record,
                "queued recovery changed the retained issuer record")
    print(f"PASS {invalid_count} malformed, aliased and invalid listener arguments; queued TLS recovered after identity refusal",
          flush=True)


def stop_acceptor(worker: subprocess.Popen[bytes]) -> None:
    require(worker.poll() is None, "acceptor exited before it could be stopped")
    os.kill(worker.pid, signal.SIGSTOP)
    stop_deadline = time.monotonic() + 3
    stopped_pid = 0
    stopped_status = 0
    while stopped_pid == 0 and time.monotonic() < stop_deadline:
        stopped_pid, stopped_status = os.waitpid(
            worker.pid, os.WUNTRACED | os.WNOHANG,
        )
        if stopped_pid == 0:
            time.sleep(0.01)
    require(stopped_pid == worker.pid and os.WIFSTOPPED(stopped_status) and
            os.WSTOPSIG(stopped_status) == signal.SIGSTOP,
            "acceptor did not enter the requested stopped state")


def stopped_acceptor_recovery(args, identity, state: Path, source,
                              expected_record: bytes) -> None:
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        flags = os.get_blocking(listener.fileno())
        with service.AdmissionControl.start(args, identity, state, source, 2, bootstrap=False) as signer:
            info = inherited.start_worker(stack, args, signer, identity, listener)
            ordinal, worker = info[0], info[1]
            stop_acceptor(worker)

            next_ordinal = signer.next_ordinal
            try:
                inherited.start_worker(stack, args, signer, identity, listener)
            except custody.HarnessFailure as exc:
                require(str(exc) == "previous worker can still accept from the listener",
                        "stopped listener allowed an unexpected replacement failure")
            else:
                raise custody.HarnessFailure("stopped listener accepted a replacement worker")
            require(signer.next_ordinal == next_ordinal,
                    "stopped-listener rejection consumed a signer admission")

            client = inherited.queue_client(stack, args, listener, identity, retry=False)
            backlog_ready(listener, True, "stopped acceptor consumed a queued connection")
            os.kill(worker.pid, signal.SIGKILL)
            try:
                out, err = worker.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                raise custody.HarnessFailure("stopped acceptor did not reap after kill") from None
            require(worker.returncode == -signal.SIGKILL and out == b"" and err == b"",
                    "stopped acceptor emitted an unexpected terminal stream")
            require(signer.result() == (ordinal, service.FAILED),
                    "stopped acceptor did not return one failed signer result")
            require(os.get_blocking(listener.fileno()) is flags and
                    custody.record_bytes(state) == expected_record,
                    "stopped acceptor changed shared listener flags or issuer record")

            recovered = inherited.start_worker(stack, args, signer, identity, listener)
            inherited.wait_accepted(listener, recovered, timeout=5)
            inherited.finish_client(client, identity, recovered)
            require(signer.result() == (recovered[0], service.SIGNED),
                    "post-stop worker did not sign the queued connection")
            outcomes = signer.finish(failed=True)
            require(outcomes == {ordinal: service.FAILED, recovered[0]: service.SIGNED},
                    "stopped-acceptor result set was not exact")
        require(os.get_blocking(listener.fileno()) is flags and
                custody.record_bytes(state) == expected_record,
                "stopped-acceptor recovery changed shared state")
    print("PASS SIGSTOP/WUNTRACED acceptor kill preserved the queued client for a fresh worker",
          flush=True)


def accept_timeout(args, identity, state: Path, expected_record: bytes) -> None:
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        flags = os.get_blocking(listener.fileno())
        worker, fixture_peer, _ = fixture_worker(stack, args, identity, listener)
        start = time.monotonic()
        exact_exit(
            worker, status=1, stdout=b"",
            stderr=b"armor_custody_server: AcceptTimeout\n",
            timeout=13,
            label="empty listener did not return the exact bounded accept timeout",
        )
        # Allow the supervisor 200 ms to observe LISTENING after the write.
        require(time.monotonic() - start >= 9.8, "accept deadline fired too early")
        fixture_peer.settimeout(1)
        require(fixture_peer.recv(16) == b"\x01\x06",
                "accept timeout did not cancel its prepared identity")
        require(fixture_peer.recv(16) == b"", "unexpected packet after timeout cancellation")
        require(os.get_blocking(listener.fileno()) is flags and
                custody.record_bytes(state) == expected_record,
                "accept timeout changed shared listener flags or issuer record")
    print("PASS inherited listener accept deadline and cancelled signer selection", flush=True)


def application_deadline(args, identity, state: Path, source, expected_record: bytes) -> None:
    """A second echo must not restart the worker's application budget."""
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        original = inherited.socket_identity(listener)
        first, second = b"deadline-first\n", b"deadline-second\n"
        with service.AdmissionControl.start(args, identity, state, source, 2, bootstrap=False) as signer:
            slow = inherited.queue_client(stack, args, listener, identity)
            info = inherited.start_worker(stack, args, signer, identity, listener, echoes=3)
            inherited.wait_accepted(listener, info)
            inherited.wait_established(slow)
            inherited.exchange(slow, first)
            start = time.monotonic()
            require(signer.result() == (1, service.SIGNED), "first worker did not finish signing")

            # A slow application stream no longer owns the queue or a signer slot.
            fast = inherited.queue_client(stack, args, listener, identity, retry=True)
            other = inherited.start_worker(stack, args, signer, identity, listener)
            inherited.wait_accepted(listener, other)
            inherited.finish_client(fast, identity, other)
            require(signer.finish(failed=False) == {1: service.SIGNED, 2: service.SIGNED},
                    "second handshake did not finish while the first application waited")

        time.sleep(max(0, start + 4 - time.monotonic()))
        inherited.exchange(slow, second)
        service.check_worker(info[1], info[3], status=1,
                             errors=(b"armor_custody_server: Timeout\n",))
        elapsed = time.monotonic() - start
        require(9.5 <= elapsed <= 12, "echo did not respect one ten-second application budget")
        rest, _ = slow.process.communicate(timeout=3)
        raw = bytes(slow.received) + rest
        require(len(raw) <= inherited.MAX_TRACE and slow.process.returncode == 1 and
                b"unexpected eof" in raw.lower() and b"close_notify" not in raw and
                raw.count(first) == raw.count(second) == 1 and raw.index(first) < raw.index(second),
                "timed-out application produced unexpected data or a successful shutdown")
        peer.check_open_ssl_session(raw, identity.leaf, identity.scheme, slow.suite, False, first)
        require(inherited.socket_identity(listener) == original and
                custody.record_bytes(state) == expected_record,
                "application timeout changed the retained listener or issuer state")
    print("PASS one application deadline across two echoes and a fresh parallel retry", flush=True)


def signer_disconnect_recovery(args, identity, state: Path, source,
                               expected_record: bytes, *, simultaneous: bool) -> None:
    with ExitStack() as stack:
        listener = inherited.create_listener(stack)
        flags = os.get_blocking(listener.fileno())
        with service.AdmissionControl.start(args, identity, state, source, 1, bootstrap=False) as signer:
            info = inherited.start_worker(stack, args, signer, identity, listener)
            if simultaneous:
                # Deliver listener readiness and signer loss on the same poll.
                stop_acceptor(info[1])
                client = inherited.queue_client(stack, args, listener, identity, retry=False)
            signer.process.kill()
            try:
                signer_status = signer.process.wait(timeout=5)
                signer_out = signer.process.stdout.read() if signer.process.stdout is not None else b""
                signer_err = signer.process.stderr.read() if signer.process.stderr is not None else b""
            except subprocess.TimeoutExpired:
                raise custody.HarnessFailure("disconnected signer did not stop") from None
            require(signer_status == -signal.SIGKILL and signer_out == b"" and signer_err == b"",
                    "disconnected signer emitted an unexpected terminal stream")
            if simultaneous:
                backlog_ready(listener, True, "queued client disappeared before worker resume")
                os.kill(info[1].pid, signal.SIGCONT)
            exact_exit(
                info[1], status=1, stdout=b"",
                stderr=b"armor_custody_server: SignerUnavailable\n",
                timeout=WORKER_TIMEOUT,
                label="acceptor did not report the exact signer disconnect",
            )
            require(os.get_blocking(listener.fileno()) is flags and
                    custody.record_bytes(state) == expected_record,
                    "signer loss changed shared listener flags or issuer record")

        if not simultaneous:
            client = inherited.queue_client(stack, args, listener, identity, retry=False)
        backlog_ready(listener, True, "queued recovery client was absent after signer disconnect")
        with service.AdmissionControl.start(args, identity, state, source, 1, bootstrap=False) as recovered_signer:
            recovered = inherited.start_worker(stack, args, recovered_signer, identity, listener)
            inherited.wait_accepted(listener, recovered, timeout=5)
            inherited.finish_client(client, identity, recovered)
            require(recovered_signer.result() == (recovered[0], service.SIGNED),
                    "fresh signer did not serve the connection after disconnect")
            recovered_signer.finish(failed=False)
        require(os.get_blocking(listener.fileno()) is flags and
                custody.record_bytes(state) == expected_record,
                "signer recovery changed shared listener flags or issuer record")
    print(f"PASS signer disconnect queued={simultaneous} released custody and a fresh signer served the same listener",
          flush=True)


def exercise(args, work: Path) -> None:
    work.mkdir(mode=0o700)
    identities, first, _, _ = strict.provision(args.openssl, work, ISSUER)
    identity = identities[ISSUER]
    # A second ML-DSA scheme supplies a valid but mismatched public leaf while
    # the admitted signer remains bound to the ML-DSA-65 public identity.
    wrong_identity = identities["mldsa44"]
    state = custody.state_directory(work, "listener-state")
    expected_record = strict.accept(
        args, identity, ISSUER, state, first, bootstrap=True, retry=False,
    )

    queued_recovery(args, identity, wrong_identity, state, first, expected_record)
    stopped_acceptor_recovery(args, identity, state, first, expected_record)
    accept_timeout(args, identity, state, expected_record)
    application_deadline(args, identity, state, first, expected_record)
    for simultaneous in (False, True):
        signer_disconnect_recovery(args, identity, state, first, expected_record, simultaneous=simultaneous)
    require(strict.accept(args, identity, ISSUER, state, first, retry=False) == expected_record,
            "issuer state could not be reopened after listener failures")
    print("PASS custody inherited-listener recovery with retained issuer state", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="custody-service-listener-",
                                     dir=custody.cache_directory()) as tmp:
        exercise(args, Path(tmp) / "run")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody inherited-listener acceptance ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
