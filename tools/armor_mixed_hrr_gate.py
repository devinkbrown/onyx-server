#!/usr/bin/env python3
"""One-shot loopback gate that holds and then passes through a real TLS HRR.

This is a deliberately narrow fixture for the mixed-credential process-handoff
acceptance check. It accepts one local client, connects only to the supplied
127.0.0.1 backend, buffers only the backend's first TLS record, and then relays
that one connection unchanged after ``release()``.
"""

from __future__ import annotations

from dataclasses import dataclass
import select
import socket
import threading
import time
from typing import Self


HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c"
)
_TLS_HANDSHAKE = 22
_MAX_FIRST_RECORD_BODY = 18_432
_MAX_RELAY_BYTES = 1 << 20
_MAX_TIMEOUT = 30.0


@dataclass(frozen=True, slots=True)
class HRRReceipt:
    random: bytes
    count: int
    record_length: int


class HRRGate:
    """Hold the first genuine TLS 1.3 HRR from one loopback predecessor.

    ``backend_addr`` must be the predecessor's IPv4 loopback socket. The
    ephemeral listener exposed as ``address`` accepts exactly one local client.
    ``wait_ready`` returns only after the first complete TLS record is proven to
    contain exactly one TLS 1.3 HelloRetryRequest. ``release`` then forwards the
    original bytes and keeps forwarding the same test connection until close.
    """

    def __init__(self, backend_addr: tuple[str, int], timeout: float = 10.0):
        if (
            not isinstance(backend_addr, tuple)
            or len(backend_addr) != 2
            or backend_addr[0] != "127.0.0.1"
            or not isinstance(backend_addr[1], int)
            or isinstance(backend_addr[1], bool)
            or not 1 <= backend_addr[1] <= 65535
        ):
            raise ValueError("backend must be an IPv4 127.0.0.1 socket")
        if not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= _MAX_TIMEOUT:
            raise ValueError(f"timeout must be between 0.1 and {_MAX_TIMEOUT:g} seconds")

        self.backend_addr = backend_addr
        self.timeout = float(timeout)
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._listener.bind(("127.0.0.1", 0))
            self._listener.listen(1)
            self._listener.settimeout(self.timeout)
        except Exception:
            self._listener.close()
            raise
        self.address = ("127.0.0.1", self._listener.getsockname()[1])
        self.receipt: HRRReceipt | None = None
        self._ready = threading.Event()
        self._release = threading.Event()
        self._cancel = threading.Event()
        self._done = threading.Event()
        self._lock = threading.Lock()
        self._client: socket.socket | None = None
        self._backend: socket.socket | None = None
        self._failure: RuntimeError | None = None
        self._relay_reset: ConnectionResetError | BrokenPipeError | None = None
        self._verified_close = False
        self._thread: threading.Thread | None = None
        self._entered = False

    def __enter__(self) -> Self:
        if self._entered:
            raise RuntimeError("HRR gate cannot be entered twice")
        self._entered = True
        self._thread = threading.Thread(target=self._serve_one, name="armor-mixed-hrr-gate", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self._release.set()
        thread = self._thread
        if thread is not None:
            if exc_type is None:
                self._done.wait(min(0.5, self.timeout))
            if thread.is_alive():
                self._close_sockets()
                thread.join(0.5)
            if thread.is_alive() and exc_type is None:
                raise RuntimeError("HRR gate worker did not stop before its deadline")
        try:
            self._listener.close()
        except OSError:
            pass
        if self._failure is not None and exc_type is None:
            raise self._failure
        if self._relay_reset is not None and exc_type is None and not self._verified_close:
            raise RuntimeError(f"HRR gate connection ended prematurely: {self._relay_reset}")
        return False

    def _close_sockets(self) -> None:
        try:
            self._listener.close()
        except OSError:
            pass
        with self._lock:
            streams = (self._client, self._backend)
        for stream in streams:
            if stream is not None:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    stream.close()
                except OSError:
                    pass

    def wait_ready(self) -> HRRReceipt:
        """Wait for one validated HRR record to be buffered and withheld."""
        if not self._entered:
            raise RuntimeError("HRR gate must be entered before waiting")
        if not self._ready.wait(self.timeout + 0.1):
            raise RuntimeError("timed out waiting for the predecessor HRR")
        if self._failure is not None:
            raise self._failure
        receipt = self.receipt
        if receipt is None:
            raise RuntimeError("HRR gate became ready without an HRR receipt")
        return receipt

    def release(self) -> None:
        """Forward the unchanged HRR record to the waiting local client."""
        if not self._ready.is_set():
            raise RuntimeError("cannot release HRR before wait_ready succeeds")
        if self._failure is not None:
            raise self._failure
        self._release.set()

    def cancel_at_retry(self) -> None:
        """Close both legs after a verified HRR, before relaying it."""
        self.wait_ready()
        if self._release.is_set():
            raise RuntimeError("cannot cancel a released retry")
        self._cancel.set()
        self._release.set()

    def confirm_verified_close(self) -> None:
        """Both peers succeeded and OpenSSL authenticated the server's close_notify."""
        if self.receipt is None or not self._release.is_set():
            raise RuntimeError("cannot confirm TLS shutdown before HRR release")
        self._verified_close = True

    def _serve_one(self) -> None:
        deadline = time.monotonic() + self.timeout
        try:
            client, peer = self._listener.accept()
            if peer[0] != "127.0.0.1":
                client.close()
                raise RuntimeError("HRR gate accepts only a 127.0.0.1 client")
            client.settimeout(self.timeout)
            with self._lock:
                self._client = client

            backend = socket.create_connection(self.backend_addr, timeout=self._remaining(deadline))
            backend.settimeout(self.timeout)
            with self._lock:
                self._backend = backend

            # The predecessor cannot send its HRR until the one ClientHello has
            # been forwarded. Keep both directions opaque up to that response.
            while True:
                ready, _, _ = select.select((client, backend), (), (), self._remaining(deadline))
                if not ready:
                    raise RuntimeError("timed out waiting for predecessor HRR bytes")
                if client in ready:
                    request = client.recv(64 * 1024)
                    if not request:
                        raise RuntimeError("local client closed before predecessor HRR")
                    backend.sendall(request)
                if backend in ready:
                    record = self._read_first_record(backend, deadline)
                    self.receipt = self._validate_hrr_record(record)
                    self._ready.set()
                    if not self._release.wait(self.timeout):
                        raise RuntimeError("timed out waiting for HRR release")
                    if self._cancel.is_set():
                        # A compatibility ChangeCipherSpec may follow the
                        # retry. Half-close and drain it to avoid a TCP reset
                        # from closing a socket with unread input.
                        backend.shutdown(socket.SHUT_WR)
                        tail = bytearray()
                        while True:
                            data = backend.recv(7)
                            if not data:
                                break
                            tail.extend(data)
                            if len(tail) > 6:
                                raise RuntimeError("more than a compatibility record after retry")
                        if tail and tail != b"\x14\x03\x03\x00\x01\x01":
                            raise RuntimeError("unexpected record after cancelled retry")
                        return
                    client.sendall(record)
                    try:
                        self._relay_after_hrr(client, backend)
                    except (ConnectionResetError, BrokenPipeError) as exc:
                        # The one-shot server exits after sending close_notify.
                        # Its socket can reset when OpenSSL replies. Require the
                        # caller to verify the inbound alert and both outcomes.
                        self._relay_reset = exc
                    return
        except Exception as exc:
            if isinstance(exc, RuntimeError) and str(exc).startswith("HRR gate"):
                failure = exc
            else:
                failure = RuntimeError(f"HRR gate failed: {type(exc).__name__}: {exc}")
            with self._lock:
                self._failure = failure
            self._ready.set()
            self._release.set()
        finally:
            with self._lock:
                streams = (self._client, self._backend)
                self._client = None
                self._backend = None
            for stream in streams:
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            self._done.set()

    def _relay_after_hrr(self, client: socket.socket, backend: socket.socket) -> None:
        active = {client, backend}
        forwarded = 0
        deadline = time.monotonic() + self.timeout
        while active:
            ready, _, _ = select.select(tuple(active), (), (), self._remaining(deadline))
            if not ready:
                raise RuntimeError("HRR gate timed out finishing the supervised TLS connection")
            for source in ready:
                destination = backend if source is client else client
                data = source.recv(64 * 1024)
                if not data:
                    active.remove(source)
                    try:
                        destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                forwarded += len(data)
                if forwarded > _MAX_RELAY_BYTES:
                    raise RuntimeError("HRR gate TLS exchange exceeded its one-connection byte bound")
                destination.sendall(data)
                deadline = time.monotonic() + self.timeout

    @staticmethod
    def _remaining(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("HRR gate deadline expired")
        return remaining

    @classmethod
    def _read_first_record(cls, backend: socket.socket, deadline: float) -> bytes:
        header = cls._read_exact(backend, 5, deadline)
        body_length = int.from_bytes(header[3:5], "big")
        if header[0] != _TLS_HANDSHAKE or body_length < 4 or body_length > _MAX_FIRST_RECORD_BODY:
            raise RuntimeError("predecessor did not begin its response with a bounded handshake record")
        return header + cls._read_exact(backend, body_length, deadline)

    @classmethod
    def _read_exact(cls, stream: socket.socket, length: int, deadline: float) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            stream.settimeout(cls._remaining(deadline))
            part = stream.recv(length - len(chunks))
            if not part:
                raise RuntimeError("predecessor closed during its first handshake record")
            chunks.extend(part)
        return bytes(chunks)

    @staticmethod
    def _validate_hrr_record(record: bytes) -> HRRReceipt:
        if (
            len(record) < 9
            or record[0] != _TLS_HANDSHAKE
            or record[1:3] != b"\x03\x03"
            or int.from_bytes(record[3:5], "big") != len(record) - 5
        ):
            raise RuntimeError("predecessor first record is not a complete TLS 1.3 HRR candidate")
        fragment = record[5:]
        if fragment[0] != 2 or int.from_bytes(fragment[1:4], "big") != len(fragment) - 4:
            raise RuntimeError("predecessor first handshake record does not contain exactly one ServerHello")
        body = fragment[4:]
        if len(body) < 40 or body[:2] != b"\x03\x03" or body[2:34] != HRR_RANDOM:
            raise RuntimeError("predecessor first ServerHello is not the TLS HelloRetryRequest")

        pos = 34
        session_id_len = body[pos]
        pos += 1
        if session_id_len > 32 or len(body) - pos < session_id_len + 5:
            raise RuntimeError("predecessor HRR has malformed session or suite fields")
        pos += session_id_len + 2  # legacy_session_id_echo and cipher_suite
        if body[pos] != 0:
            raise RuntimeError("predecessor HRR has a nonzero legacy compression field")
        pos += 1
        extensions_length = int.from_bytes(body[pos : pos + 2], "big")
        pos += 2
        if len(body) - pos != extensions_length:
            raise RuntimeError("predecessor HRR extensions are not exactly framed")

        end = pos + extensions_length
        tls13_seen = False
        while pos < end:
            if end - pos < 4:
                raise RuntimeError("predecessor HRR has a truncated extension header")
            extension_type = int.from_bytes(body[pos : pos + 2], "big")
            extension_length = int.from_bytes(body[pos + 2 : pos + 4], "big")
            pos += 4
            if end - pos < extension_length:
                raise RuntimeError("predecessor HRR has a truncated extension body")
            if extension_type == 43:
                if tls13_seen or body[pos : pos + extension_length] != b"\x03\x04":
                    raise RuntimeError("predecessor HRR does not select TLS 1.3 exactly once")
                tls13_seen = True
            pos += extension_length
        if not tls13_seen:
            raise RuntimeError("predecessor HRR omitted the TLS 1.3 supported_versions extension")
        return HRRReceipt(random=HRR_RANDOM, count=1, record_length=len(record))
