#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise supervisor-fed admission to one loopback ML-DSA signer.

The harness provisions disposable identities and CRLs, gives private key bytes
only to the signer, and passes each worker a fresh unnamed seqpacket endpoint.
All TLS traffic is confined to 127.0.0.1.
"""
from __future__ import annotations

import argparse
import array
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_strict as strict
import armor_mldsa_client_interop as trace
import armor_mldsa_server_interop as server

require = custody.require
SIGNED, CANCELLED, FAILED = 1, 2, 3
MAX_OUTSTANDING = 8
MAX_SERVICE_WORKERS = 65_535
ACTIVATION_TIMEOUT = 15
RESULT_TIMEOUT = 15
MAX_REFRESH_MS = 30_000
REAP_TIMEOUT = 3
CHECKPOINT_SIZE = 158


class DrainTimeout(custody.HarnessFailure):
    """The supervisor stopped and reaped a signer after its control channel closed."""


class LateDrainExit(custody.HarnessFailure):
    """An exit was first observed after the deadline without a confirmed forced stop."""


class ExitUnconfirmed(custody.HarnessFailure):
    """The old process may still own the issuer store. Do not start a replacement."""


def validate_budget(value: int) -> None:
    require(type(value) is int and 1 <= value <= MAX_REFRESH_MS, "invalid signer time budget")


def recv_packet(control: socket.socket, size: int, timeout: float) -> bytes:
    """Receive one exact packet without accepting or leaking ancillary FDs."""
    control.settimeout(timeout)
    # No ancillary buffer: the kernel marks CTRUNC and closes any received FDs.
    packet, ancillary, flags, _ = control.recvmsg(size, 0)
    require(not ancillary and not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)),
            "unexpected control packet metadata")
    require(packet, "admission control closed before its packet")
    return packet


def recv_activation(control: socket.socket, count: int, timeout: float = ACTIVATION_TIMEOUT) -> int:
    """Validate AV01, the finite worker count, and its advertised capacity."""
    packet = recv_packet(control, 9, timeout)
    require(len(packet) == 9 and packet[:4] == b"AV01", "invalid activation packet")
    received_count = struct.unpack(">I", packet[4:8])[0]
    capacity = packet[8]
    require(received_count == count and capacity == min(MAX_OUTSTANDING, count) and capacity > 0,
            "activation count or capacity did not match the request")
    return capacity


def send_admission(control: socket.socket, ordinal: int, worker_endpoint: socket.socket) -> None:
    """Send AC01 and one fresh worker endpoint using SCM_RIGHTS."""
    require(1 <= ordinal <= 0xFFFFFFFF, "admission ordinal is out of range")
    fd = worker_endpoint.fileno()
    require(fd >= 0, "worker endpoint is closed")
    packet = b"AC01" + struct.pack(">I", ordinal)
    sent = control.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                      array.array("i", [fd]))])
    require(sent == len(packet), "short admission control packet")


def recv_result(control: socket.socket, timeout: float = RESULT_TIMEOUT) -> tuple[int, int]:
    """Receive AR01 and return its ordinal and signed/cancelled/failed status."""
    packet = recv_packet(control, 9, timeout)
    require(len(packet) == 9 and packet[:4] == b"AR01", "invalid worker result packet")
    ordinal = struct.unpack(">I", packet[4:8])[0]
    status = packet[8]
    require(ordinal > 0 and status in (SIGNED, CANCELLED, FAILED), "invalid worker result")
    return ordinal, status


def _stop_child(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            stream.close()


def _child_descriptors(control: socket.socket, witness: socket.socket | None) -> tuple[int, ...]:
    if witness is None:
        return (control.fileno(),)
    require(witness.fileno() >= 3 and witness.fileno() != control.fileno(),
            "invalid issuer witness endpoint")
    return control.fileno(), witness.fileno()


def _signer_command(args, identity, control_fd: int, count: int, state: Path,
                    source: tuple[Path, int], *, bootstrap: bool, checkpoint: bytes | None,
                    schedule: tuple = (), refresh: tuple[Path, int] | None = None,
                    witness: socket.socket | None = None) -> list[str]:
    if witness is not None:
        schedule += ("--witness-fd", witness.fileno())
    command = custody.process_command(
        args.qemu, args.signer, "--admit", control_fd, count, *schedule,
        identity.scheme, identity.ca["der"], identity.leaf,
        "--crl", *source, "--bootstrap-crl-state" if bootstrap else "--crl-state", state,
    )
    if checkpoint is not None:
        # Only the public AMCF record belongs in argv. The signer decodes it
        # against the configured issuer and reconciles the complete history.
        require(type(checkpoint) is bytes and len(checkpoint) == CHECKPOINT_SIZE and
                checkpoint.startswith(b"AMCF\x01"), "invalid public issuer checkpoint")
        command.extend(("--crl-checkpoint", checkpoint.hex()))
    if refresh is not None:
        command.extend(("--refresh-crl", str(refresh[0]), str(refresh[1])))
    return command


def refuse_activation(args, identity, state: Path, source: tuple[Path, int], *,
                      checkpoint: bytes | None = None, bootstrap: bool = False,
                      witness: socket.socket | None = None) -> None:
    """Require a controlled signer refusal without an admission announcement."""
    with ExitStack() as stack:
        if witness is not None:
            stack.enter_context(witness)
        supervisor, channel = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        stack.enter_context(supervisor)
        stack.enter_context(channel)
        command = _signer_command(args, identity, channel.fileno(), 1, state, source,
                                  bootstrap=bootstrap, checkpoint=checkpoint, witness=witness)
        proc = batch.child(stack, command, _child_descriptors(channel, witness), private=True)
        if witness is not None:
            witness.close()
        channel.close()
        proc.stdin.write(identity.key)
        proc.stdin.close()
        supervisor.settimeout(ACTIVATION_TIMEOUT)
        packet, ancillary, flags, _ = supervisor.recvmsg(9, 0)
        require(not packet and not ancillary and not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)),
                "refused signer announced admission capacity")
        require(proc.wait(timeout=5) == 1 and proc.stdout.read() == b"" and
                proc.stderr.read() == b"armor_custody_signer: failed\n",
                "unexpected signer activation status or diagnostics")


class AdmissionControl:
    """One admitted service process and its finite supervisor control plane.

    ``start`` waits for activation. ``admit`` returns ``(ordinal, socket)``;
    pass that socket unchanged to one TLS worker and close the supervisor's
    copy. ``result`` accepts unordered worker results. ``finish`` checks the
    exact terminal receipts and exit status after all requested workers finish.
    """

    def __init__(self, process: subprocess.Popen[bytes], control: socket.socket,
                 count: int, capacity: int):
        self.process = process
        self.control = control
        self.count = count
        self.capacity = capacity
        self.next_ordinal = 1
        self.active: set[int] = set()
        self.results: dict[int, int] = {}
        self._closed = False
        self._draining = False

    @classmethod
    def start(cls, args, identity, state: Path, source: tuple[Path, int], count: int,
              *, refresh: tuple[Path, int] | None = None, bootstrap: bool = True,
              interval_ms: int | None = None,
              refresh_timeout_ms: int | None = None,
              checkpoint: bytes | None = None,
              witness: socket.socket | None = None) -> "AdmissionControl":
        """Take ownership of the optional witness endpoint, even on startup failure."""
        with ExitStack() as stack:
            if witness is not None:
                stack.enter_context(witness)
            require(1 <= count <= MAX_SERVICE_WORKERS, "service worker count is out of range")
            interval = ()
            if interval_ms is not None:
                require(refresh is not None and 1 <= interval_ms <= 0xFFFFFFFF,
                        "invalid periodic update configuration")
                interval = ("--refresh-interval-ms", interval_ms)
            if refresh_timeout_ms is not None:
                validate_budget(refresh_timeout_ms)
                require(refresh is not None, "missing timed refresh source")
                interval += ("--refresh-timeout-ms", refresh_timeout_ms)
            supervisor, signer_control = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(supervisor)
            stack.enter_context(signer_control)
            command = _signer_command(
                args, identity, signer_control.fileno(), count, state, source, bootstrap=bootstrap,
                checkpoint=checkpoint, schedule=interval, refresh=refresh, witness=witness,
            )
            proc = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=_child_descriptors(signer_control, witness), close_fds=True,
            )
            stack.callback(_stop_child, proc)
            if witness is not None:
                witness.close()
            signer_control.close()
            require(proc.stdin is not None, "signer key input unavailable")
            try:
                proc.stdin.write(identity.key)
            finally:
                proc.stdin.close()
            capacity = recv_activation(supervisor, count)
            controller = cls(proc, supervisor, count, capacity)
            stack.pop_all()  # Control and child now belong to the controller.
            return controller

    def admit(self) -> tuple[int, socket.socket]:
        require(not self._closed and self.next_ordinal <= self.count,
                "all service workers have already been admitted")
        require(len(self.active) < self.capacity, "service admission capacity is full")
        signer_endpoint, worker_endpoint = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        ordinal = self.next_ordinal
        try:
            send_admission(self.control, ordinal, signer_endpoint)
        except Exception:
            signer_endpoint.close()
            worker_endpoint.close()
            raise
        signer_endpoint.close()
        self.next_ordinal += 1
        self.active.add(ordinal)
        return ordinal, worker_endpoint

    def result(self, timeout: float = RESULT_TIMEOUT) -> tuple[int, int]:
        require(not self._closed, "service control is closed")
        ordinal, status = recv_result(self.control, timeout)
        require(ordinal in self.active and ordinal not in self.results,
                "result did not name one outstanding worker")
        self.active.remove(ordinal)
        self.results[ordinal] = status
        return ordinal, status

    def _wait_for_retirement(self, deadline: float) -> None:
        """Require the end of the finite report stream before starting the grace period."""
        left = deadline - time.monotonic()
        require(left > 0, "signer retirement deadline expired")
        poller = select.poll()
        poller.register(self.control.fileno(), select.POLLIN)
        events = poller.poll(max(1, int(left * 1000)))
        require(len(events) == 1 and events[0][1] & select.POLLHUP and
                not events[0][1] & (select.POLLNVAL | select.POLLERR),
                "signer control did not close after its final result")
        self.control.setblocking(False)
        data, ancillary, flags, _ = self.control.recvmsg(9, 0)
        require(not data and not ancillary and not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)),
                "unexpected trailing signer packet")
        require(time.monotonic() < deadline, "signer retirement deadline expired")

    def _wait_for_drain(self, budget_ms: int) -> int:
        """Own only this supervisor's child. An expired drain never counts as success."""
        end = time.monotonic() + budget_ms / 1000
        try:
            status = self.process.wait(timeout=max(0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            self.process.kill()
        else:
            # A delayed wakeup can observe a normal exit after the budget.
            if time.monotonic() >= end:
                raise LateDrainExit("signer exit observed after drain deadline")
            return status
        try:
            status = self.process.wait(timeout=REAP_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise ExitUnconfirmed("signer exit unconfirmed after drain timeout") from None
        if status != -signal.SIGKILL:
            raise LateDrainExit("signer exited while the supervisor requested a stop")
        require(self.process.stdout.read() == b"" and self.process.stderr.read() == b"",
                "unexpected signer output after drain timeout")
        raise DrainTimeout("signer drain exceeded grace period and was reaped")

    def finish(self, *, failed: bool | None = None, refresh_failed: bool = False,
               timeout: float = RESULT_TIMEOUT, drain_timeout_ms: int | None = None) -> dict[int, int]:
        require(not self._closed and not self._draining, "signer drain is terminal")
        if drain_timeout_ms is not None:
            validate_budget(drain_timeout_ms)
        require(self.next_ordinal == self.count + 1, "service count was not fully admitted")
        # A second wait may observe a late normal exit. It must never turn a
        # timed failure into a clean shutdown, even through the untimed API.
        self._draining = drain_timeout_ms is not None
        deadline = time.monotonic() + timeout
        while len(self.results) < self.count:
            left = deadline - time.monotonic()
            require(left > 0, "service result deadline expired")
            self.result(left)
        had_failure = any(status == FAILED for status in self.results.values())
        require(not any(status not in (SIGNED, CANCELLED, FAILED) for status in self.results.values()),
                "service returned an invalid worker status")
        if failed is not None:
            require(had_failure == failed, "service failure summary did not match worker results")
        # A periodic issuer transaction can fail without a failed worker.
        process_failed = had_failure or refresh_failed
        if drain_timeout_ms is None:
            try:
                status = self.process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise custody.HarnessFailure("signer did not stop after its finite worker count") from None
        else:
            self._wait_for_retirement(deadline)
            status = self._wait_for_drain(drain_timeout_ms)
        out = self.process.stdout.read() if self.process.stdout is not None else b""
        err = self.process.stderr.read() if self.process.stderr is not None else b""
        self.control.settimeout(1)
        trailing, ancillary, flags, _ = self.control.recvmsg(9, 0)
        require(not trailing and not ancillary and not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)),
                "signer sent an extra control packet after its final result")
        require(out == b"" and status == int(process_failed) and
                err == (b"armor_custody_signer: failed\n" if process_failed else b""),
                "signer terminal receipt or exit status was incorrect")
        return dict(self.results)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.control.close()
        _stop_child(self.process)

    def __enter__(self) -> "AdmissionControl":
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.close()
        return False


def start_worker(stack: ExitStack, args, service: AdmissionControl, identity):
    ordinal, endpoint = service.admit()
    try:
        command = custody.process_command(
            args.qemu, args.server, endpoint.fileno(), identity.scheme,
            identity.ca["der"], identity.leaf,
        )
        worker = batch.child(stack, command, (endpoint.fileno(),))
    finally:
        endpoint.close()
    stack.callback(_stop_child, worker)
    address, listening = custody.wait_for_listening(worker)
    return ordinal, worker, address, listening


def check_worker(worker: subprocess.Popen[bytes], listening: bytes, *, status: int,
                 receipt: bytes | None = None, errors: tuple[bytes, ...] = (b"",)) -> None:
    try:
        out, err = worker.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        raise custody.HarnessFailure("TLS worker did not terminate within its bound") from None
    require(worker.returncode == status and out == (receipt or b"") and err in errors,
            "TLS worker returned an unexpected exact receipt")
    require(listening.startswith(b"LISTENING 127.0.0.1:"), "worker listener was not loopback")


def hold_worker(stack: ExitStack, args, worker_info, identity, index: int):
    listener = (worker_info[1], worker_info[2])
    held = batch.hold_retry(stack, args, listener, identity, index)
    stack.callback(_stop_child, held[2])
    got = held[0].wait_ready()
    require(got.count == 1 and got.random == batch.gate.HRR_RANDOM,
            "service exercise did not hold a genuine TLS retry")
    require(held[1].poll() is None and held[2].poll() is None, "held TLS worker exited early")
    return held


def direct_echo(args, identity, worker_info) -> None:
    _, worker, address, listening = worker_info
    custody.openssl_echo(args.openssl, address, identity.ca["cert"], server.SUITES[1],
                         False, identity.leaf, identity.scheme)
    expected = f"{server.pass_line(identity.scheme, False, 'A', len(server.ECHO))}\n".encode("ascii")
    check_worker(worker, listening, status=0, receipt=expected)


def no_authentication_flight(args, identity, worker_info) -> None:
    _, worker, address, listening = worker_info
    command = server.openssl_client_args(
        args.openssl, address, identity.ca["cert"], server.SUITES[1], False,
    )
    try:
        client = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        raise custody.HarnessFailure("late refusal client exceeded its bound") from None
    require(client.returncode != 0, "late refused worker unexpectedly completed TLS")
    for kind in (b"Certificate", b"CertificateVerify", b"Finished"):
        require(not trace.handshake_blocks(client.stdout, b"<<<", kind),
                "late refused worker sent an authentication flight")
    check_worker(worker, listening, status=1,
                 errors=(b"armor_custody_server: InternalError\n",
                         b"armor_custody_server: SigningUnavailable\n",
                         b"armor_custody_server: PeerClosed\n"))


def service_overlap(args, work: Path, identity, issuer: str, first, second) -> tuple[int, int]:
    state = custody.state_directory(work, "service-overlap")
    reference = custody.state_directory(work, "service-overlap-reference")
    expected_record = strict.accept(args, identity, issuer, reference, first, bootstrap=True, refresh=second)
    with ExitStack() as stack:
        with AdmissionControl.start(args, identity, state, first, 10, refresh=second) as service:
            workers = [start_worker(stack, args, service, identity) for _ in range(8)]
            began = time.monotonic()
            held = [hold_worker(stack, args, item, identity, i) for i, item in enumerate(workers)]

            for item in reversed(held[1:]):
                item[0].release()
            for item in reversed(held[1:]):
                batch.finish_retry(item, identity, success=True)
            first_seven = [service.result() for _ in range(7)]
            require({ordinal for ordinal, _ in first_seven} == set(range(2, 9)) and
                    all(status == SIGNED for _, status in first_seven),
                    "unordered released worker results were not exact")

            extra = []
            next_client_ms = []
            for _ in range(2):
                client_started = time.monotonic()
                info = start_worker(stack, args, service, identity)
                direct_echo(args, identity, info)
                next_client_ms.append(int((time.monotonic() - client_started) * 1000))
                result = service.result()
                require(result == (info[0], SIGNED), "newly admitted worker did not sign exactly once")
                extra.append(info[0])
            require(len(extra) == 2 and time.monotonic() - began < 8.5,
                    "new admissions did not finish before the held selection lease")

            held[0][0].release()
            batch.finish_retry(held[0], identity, success=True)
            require(service.result() == (1, SIGNED), "withheld first worker lost its result")
            outcomes = service.finish(failed=False)
            require(set(outcomes) == set(range(1, 11)) and all(v == SIGNED for v in outcomes.values()),
                    "shared service did not return ten exact signed results")
    require(custody.record_bytes(state) == expected_record,
            "shared refresh did not persist the expected issuer decision")
    return tuple(next_client_ms)


def cancel_before_pin(stack: ExitStack, args, service: AdmissionControl, identity):
    info = start_worker(stack, args, service, identity)
    _, worker, address, listening = info
    host, port = address.rsplit(":", 1)
    require(host == "127.0.0.1", "pre-pin cancellation target was not loopback")
    try:
        with socket.create_connection((host, int(port)), timeout=3):
            pass
    except OSError:
        raise custody.HarnessFailure("pre-pin loopback cancellation failed") from None
    check_worker(worker, listening, status=1,
                 errors=(b"armor_custody_server: ConnectionClosed\n",))
    return info[0]


def cancel_after_pin(stack: ExitStack, args, service: AdmissionControl, identity):
    info = start_worker(stack, args, service, identity)
    held = hold_worker(stack, args, info, identity, 0)
    relay, worker, peer, _ = held
    relay.cancel_at_retry()
    try:
        raw, _ = peer.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        raise custody.HarnessFailure("post-pin cancellation client did not stop") from None
    require(peer.returncode != 0 and not server.SERVER_HELLO_RE.search(raw),
            "cancelled retry reached the TLS client")
    for kind in (b"Certificate", b"CertificateVerify", b"Finished"):
        require(not trace.handshake_blocks(raw, b"<<<", kind),
                "post-pin cancellation sent an authentication flight")
    check_worker(worker, info[3], status=1,
                 errors=(b"armor_custody_server: ConnectionClosed\n",))
    return info[0]


def cancellation_exercise(args, work: Path, issuer: str, identity, first) -> None:
    state = custody.state_directory(work, "service-cancel")
    reference = custody.state_directory(work, "service-cancel-reference")
    expected_record = strict.accept(args, identity, issuer, reference, first, bootstrap=True)
    with ExitStack() as stack:
        with AdmissionControl.start(args, identity, state, first, 3) as service:
            first_ordinal = cancel_before_pin(stack, args, service, identity)
            require(service.result() == (first_ordinal, CANCELLED),
                    "pre-pin worker cancellation was not reported exactly")
            second_ordinal = cancel_after_pin(stack, args, service, identity)
            require(service.result() == (second_ordinal, CANCELLED),
                    "post-pin worker cancellation was not reported exactly")
            final = start_worker(stack, args, service, identity)
            strict.strict_armor(args, final[2], identity, issuer, False)
            receipt = f"{server.pass_line(identity.scheme, False, 'A', 0)}\n".encode("ascii")
            check_worker(final[1], final[3], status=0, receipt=receipt)
            require(service.result() == (final[0], SIGNED),
                    "verified worker after cancellations did not sign exactly")
            outcomes = service.finish(failed=False)
            require(outcomes == {first_ordinal: CANCELLED, second_ordinal: CANCELLED,
                                 final[0]: SIGNED}, "cancellation summary was not exact")
    require(custody.record_bytes(state) == expected_record,
            "cancellations changed the durable issuer record")


def refused_service(args, work: Path, issuer: str, retiring, first, refresh, *,
                    late_list: Path | None, expected_record: bytes | None,
                    restart_source, valid_recovery: tuple[object, tuple[Path, int], bytes] | None,
                    state_name: str) -> bytes:
    state = custody.state_directory(work, state_name)
    with ExitStack() as stack:
        with AdmissionControl.start(args, retiring, state, first, 3, refresh=refresh) as service:
            workers = [start_worker(stack, args, service, retiring) for _ in range(2)]
            held = [hold_worker(stack, args, item, retiring, i) for i, item in enumerate(workers)]

            held[0][0].release()
            batch.finish_retry(held[0], retiring, success=False)
            first_result = service.result()
            require(first_result == (workers[0][0], FAILED),
                    "refresh failure or revocation did not fail its first worker")
            if late_list is not None:
                refresh[0].write_bytes(late_list.read_bytes())

            held[1][0].release()
            batch.finish_retry(held[1], retiring, success=False)
            second_result = service.result()
            require(second_result == (workers[1][0], FAILED),
                    "failed refresh did not refuse an already pending worker")

            late = start_worker(stack, args, service, retiring)
            no_authentication_flight(args, retiring, late)
            late_result = service.result()
            require(late_result == (late[0], FAILED),
                    "late worker did not receive exactly one failed admission result")
            outcomes = service.finish(failed=True)
            require(outcomes == {workers[0][0]: FAILED, workers[1][0]: FAILED,
                                 late[0]: FAILED}, "refused service result set was not exact")
    saved = custody.record_bytes(state)
    if expected_record is not None:
        require(saved == expected_record, "revocation was not durably installed before refusal")
    strict.refuse_restart(args, retiring, state, restart_source, saved)
    if valid_recovery is not None:
        replacement, source, recovered_record = valid_recovery
        require(strict.accept(args, replacement, issuer, state, source) == recovered_record,
                "valid restart did not recover the durable issuer state")
    return saved


def issuer_state_exercises(args, work: Path, issuer: str, identities, first, second, withdrawn) -> None:
    retiring = identities["mldsa65"]
    alternate = identities["mldsa44"]
    revoked_reference = custody.state_directory(work, "revoked-reference")
    revoked_record = strict.accept(args, alternate, issuer, revoked_reference,
                                   withdrawn, bootstrap=True)
    refused_service(args, work, issuer, retiring, first, withdrawn,
                    late_list=None, expected_record=revoked_record,
                    restart_source=withdrawn,
                    valid_recovery=(alternate, withdrawn, revoked_record),
                    state_name="service-revoked")

    missing = (work / "missing-late.crl", first[1])
    renewed_reference = custody.state_directory(work, "renewed-reference")
    renewed_record = strict.accept(args, retiring, issuer, renewed_reference,
                                   second, bootstrap=True)
    original_reference = custody.state_directory(work, "original-reference")
    original_record = strict.accept(args, retiring, issuer, original_reference,
                                    first, bootstrap=True)
    # A failed refresh must leave a distinct, restart-refusing pending record;
    # the valid second list is copied into place only after that failure.
    pending_record = refused_service(args, work, issuer, retiring, first, missing,
                                     late_list=second[0], expected_record=None,
                                     restart_source=first,
                                     valid_recovery=(retiring, second, renewed_record),
                                     state_name="service-missing-refresh")
    require(pending_record != original_record and pending_record != renewed_record,
            "late list rescued a service whose earlier refresh failed")


def exercise(args, work: Path, issuer: str) -> None:
    work.mkdir(mode=0o700)
    identities, first, second, withdrawn = strict.provision(args.openssl, work, issuer)
    next_client_ms = service_overlap(args, work, identities[issuer], issuer, first, second)
    cancellation_exercise(args, work, issuer, identities[issuer], first)
    issuer_state_exercises(args, work, issuer, identities, first, second, withdrawn)
    print(f"PASS issuer={issuer} peak_held_retries=8 sustained=10 cancelled=2 failed_workers=6 "
          f"pending_refusals=2 new_admission_refusals=2 "
          f"refresh_and_restart=true next_client_1_ms={next_client_ms[0]} "
          f"next_client_2_ms={next_client_ms[1]}")


def failure_site(exc: Exception) -> str:
    """Identify the innermost check in this driver without printing child output."""
    site = "unknown"
    frame = exc.__traceback__
    while frame is not None:
        if frame.tb_frame.f_globals is globals():
            site = f"{frame.tb_frame.f_code.co_name}:{frame.tb_lineno}"
        frame = frame.tb_next
    return site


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
    with tempfile.TemporaryDirectory(prefix="custody-service-", dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)
    print("PASS all three ML-DSA issuers with bounded supervisor-fed worker admission")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service acceptance ({type(exc).__name__}) site={failure_site(exc)}",
              file=sys.stderr)
        raise SystemExit(1) from None
