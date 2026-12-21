#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local supervisor helpers for the Linux custody listener.

Give the listening socket to one acceptor at a time. Wait for ACCEPTED or
reap that worker before handing it to the next acceptor.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
import fcntl
import os
import select
import socket
import subprocess
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_mldsa_client_interop as trace
import armor_mldsa_server_interop as peer

require = custody.require
MAX_TRACE = 512 * 1024


class Listener(socket.socket):
    """Only the supervisor thread changes the current acceptor."""
    acceptor: subprocess.Popen[bytes] | None = None


def create_listener(stack: ExitStack) -> Listener:
    listener = stack.enter_context(Listener(socket.AF_INET, socket.SOCK_STREAM))
    listener.setblocking(False)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    return listener


def socket_identity(listener: socket.socket):
    fd = listener.fileno()
    stat = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    require(listener.getsockname()[0] == "127.0.0.1" and flags & os.O_NONBLOCK and
            listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1,
            "supervisor lost its nonblocking loopback listener")
    return stat.st_dev, stat.st_ino, listener.getsockname(), flags, fcntl.fcntl(fd, fcntl.F_GETFD)


def start_worker(stack: ExitStack, args, signer, identity, listener: Listener, *, echoes=1):
    # poll reaps an exited child. A stopped worker still owns its accept
    # right and must be reaped before it can be replaced.
    require(listener.acceptor is None or listener.acceptor.poll() is not None,
            "previous worker can still accept from the listener")
    original = socket_identity(listener)
    port = listener.getsockname()[1]
    ordinal, endpoint = signer.admit()
    with endpoint:
        command = custody.process_command(
            args.qemu, args.server, endpoint.fileno(), identity.scheme,
            identity.ca["der"], identity.leaf, "--listener", listener.fileno(), port,
        )
        if echoes != 1:
            command.extend(("--echo-count", str(echoes)))
        worker = batch.child(stack, command, (endpoint.fileno(), listener.fileno()))
        listener.acceptor = worker
    stack.callback(service._stop_child, worker)
    try:
        address, listening = custody.wait_for_listening(worker)
        require(address == f"127.0.0.1:{port}" and socket_identity(listener) == original,
                "worker did not adopt the supervisor socket unchanged")
    except BaseException:
        service._stop_child(worker)
        raise
    return ordinal, worker, address, listening


def wait_accepted(listener: Listener, info, timeout: float = 5) -> None:
    """Read only the post-close confirmation. Leave later TLS receipts unread."""
    _, worker, address, _ = info
    require(listener.acceptor is worker, "wrong worker for the listener's accept confirmation")
    expected = f"ACCEPTED {address}\n".encode("ascii")
    fd = worker.stdout.fileno()
    deadline = time.monotonic() + timeout
    received = bytearray()
    try:
        while len(received) < len(expected):
            left = deadline - time.monotonic()
            require(left > 0 and select.select([fd], [], [], left)[0], "accept confirmation timed out")
            chunk = os.read(fd, len(expected) - len(received))
            received.extend(chunk)
            require(chunk and expected.startswith(received), "invalid inherited accept confirmation")
        listener.acceptor = None
    except BaseException:
        service._stop_child(worker)
        raise


@dataclass
class Client:
    process: subprocess.Popen[bytes]
    suite: str
    retry: bool
    received: bytearray = field(default_factory=bytearray, repr=False)

    def read_until(self, predicate, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        fd = self.process.stdout.fileno()
        while not predicate(self.received):
            left = deadline - time.monotonic()
            require(left > 0 and select.select([fd], [], [], left)[0], "client trace timed out")
            data = os.read(fd, 16384)
            require(data and len(self.received) + len(data) <= MAX_TRACE,
                    "client trace ended early or exceeded its limit")
            self.received.extend(data)


def queue_client(stack: ExitStack, args, listener: socket.socket, identity, *, retry=False) -> Client:
    """Start one real client with no active worker accepting from the queue."""
    socket_identity(listener)
    require(not select.select([listener], [], [], 0)[0], "listener already had a pending connection")
    address = "127.0.0.1:" + str(listener.getsockname()[1])
    suite = peer.SUITES[1]
    argv = peer.openssl_client_args(args.openssl, address, identity.ca["cert"], suite, retry)
    process = batch.child(stack, (*argv, "-no-CApath", "-no-CAstore", "-ign_eof"), peer=True)
    stack.callback(service._stop_child, process)
    client = Client(process, suite, retry)
    client.read_until(peer.HELLO_RE.search, 5)
    require(select.select([listener], [], [], 2)[0] and process.poll() is None,
            "client connection did not enter the inherited listener queue")
    return client


def wait_established(client: Client) -> None:
    """Wait for the client Finished while holding all application bytes back."""
    client.read_until(lambda raw: trace.handshake_header_positions(raw, b">>>", b"Finished"), 6)
    require(client.process.poll() is None and peer.ECHO not in client.received,
            "client did not retain the established TLS connection")


def exchange(client: Client, payload: bytes) -> None:
    """Demand an application echo before proceeding with the next transition."""
    require(payload and payload not in client.received, "application marker already present")
    client.process.stdin.write(payload)
    client.process.stdin.flush()
    client.read_until(lambda data: payload in data, 5)
    require(client.received.count(payload) == 1 and client.process.poll() is None,
            "incorrect intermediate echo or early client exit")


def finish_client(client: Client, identity, info, *, previous=()) -> None:
    _, worker, _, listening = info
    result, _ = client.process.communicate(peer.ECHO, timeout=8)
    out = bytes(client.received) + result
    require(client.process.returncode == 0 and len(out) <= MAX_TRACE, "queued TLS client failed")
    peer.check_open_ssl_session(out, identity.leaf, identity.scheme, client.suite,
                                client.retry, peer.ECHO)
    offset = 0
    for payload in (*previous, peer.ECHO):
        require(out.count(payload) == 1 and out.find(payload, offset) >= 0,
                "application echoes missing, repeated or reordered")
        offset = out.index(payload, offset) + len(payload)
    require(len([line for line in out.splitlines() if line.startswith(b"<<< ")
                 and b"Alert" in line and b"close_notify" in line]) == 1,
            "queued client did not receive authenticated shutdown")
    receipt = peer.pass_line(identity.scheme, client.retry, "A", len(peer.ECHO) + sum(map(len, previous)))
    service.check_worker(worker, listening, status=0, receipt=(receipt + "\n").encode("ascii"))
