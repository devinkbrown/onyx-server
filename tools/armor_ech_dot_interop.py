#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise Armor ECH publication over authenticated DNS-over-TLS.

    python3 -B tools/armor_ech_dot_interop.py --armor /path/to/armor \
        --openssl /path/to/openssl-4/apps/openssl [--qemu /path/to/qemu-aarch64]

All sockets bind to IPv4 loopback. Resolver and origin keys, certificates,
ECH keys, and logs live in a private disposable .zig-cache directory.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import armor_ech_interop as ech
import armor_ech_provision_interop as provision

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_NAME = "localhost"
RESOLVER_NAME = "resolver.test"
ALIAS_NAME = "alias.test"
SERVICE_NAME = "alternate.test"
ROOT_OWNER = "_443._irc.localhost"
DNS_SVCB = 64
DNS_A = 1
DNS_AAAA = 28
DNS_IN = 1
QUERY_FLAGS = 0x0120  # RD + AD
ANSWER_FLAGS = 0x81A0  # QR + RD + RA + AD
TTL = 600
SOA_TTL = 300
FRAGMENT_PATTERN = (1, 1, 2, 3, 5, 8, 13)
EXPECTED_QUESTIONS = [
    (ROOT_OWNER, DNS_SVCB, DNS_IN),
    (ALIAS_NAME, DNS_SVCB, DNS_IN),
    (SERVICE_NAME, DNS_A, DNS_IN),
    (SERVICE_NAME, DNS_AAAA, DNS_IN),
]
ALPN_BY_PROFILE = {"irc": "irc", "https": "h2"}


@dataclass(frozen=True)
class Question:
    identifier: int
    flags: int
    name: str
    qtype: int
    qclass: int
    encoded: bytes


def wire_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("ascii")) > 63 for label in labels):
        raise RuntimeError("invalid local DNS fixture name")
    encoded = b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\x00"
    if len(encoded) > 255:
        raise RuntimeError("local DNS fixture name is too long")
    return encoded


def decode_name(packet: bytes, start: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = start
    consumed_end: int | None = None
    visited: set[int] = set()
    for _ in range(128):
        if pos >= len(packet):
            raise RuntimeError("truncated local DNS name")
        length = packet[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                raise RuntimeError("truncated local DNS compression pointer")
            target = ((length & 0x3F) << 8) | packet[pos + 1]
            if target >= len(packet) or target in visited:
                raise RuntimeError("invalid local DNS compression pointer")
            visited.add(target)
            if consumed_end is None:
                consumed_end = pos + 2
            pos = target
            continue
        if length & 0xC0:
            raise RuntimeError("unsupported local DNS label encoding")
        pos += 1
        if length == 0:
            end = consumed_end if consumed_end is not None else pos
            return ".".join(labels).lower(), end
        if length > 63 or pos + length > len(packet):
            raise RuntimeError("invalid local DNS label length")
        try:
            labels.append(packet[pos:pos + length].decode("ascii").lower())
        except UnicodeDecodeError as exc:
            raise RuntimeError("non-ASCII local DNS question") from exc
        pos += length
    raise RuntimeError("cyclic local DNS name")


def parse_question(packet: bytes) -> Question:
    if len(packet) < 12:
        raise RuntimeError("truncated local DNS header")
    identifier, flags, qdcount, _an, _ns, _ar = struct.unpack_from("!HHHHHH", packet)
    if qdcount != 1:
        raise RuntimeError("local DNS request did not contain one question")
    name, pos = decode_name(packet, 12)
    if pos + 4 > len(packet):
        raise RuntimeError("truncated local DNS question fields")
    qtype, qclass = struct.unpack_from("!HH", packet, pos)
    return Question(identifier, flags, name, qtype, qclass, packet[12:pos + 4])


def rr(owner: str | bytes, rtype: int, ttl: int, rdata: bytes,
       declared_length: int | None = None) -> bytes:
    owner_wire = owner if isinstance(owner, bytes) else wire_name(owner)
    length = len(rdata) if declared_length is None else declared_length
    if not 0 <= ttl <= 0xFFFFFFFF or not 0 <= length <= 0xFFFF:
        raise RuntimeError("invalid local DNS fixture RR bounds")
    return owner_wire + struct.pack("!HHIH", rtype, DNS_IN, ttl, length) + rdata


def svcb_wire(priority: int, target: str, params: tuple[tuple[int, bytes], ...]) -> bytes:
    return provision.svcb_rdata(priority, target, params)


def service_rr(port: int, ech_list: bytes | None, *, target: str = SERVICE_NAME,
               ttl: int = TTL, profile: str = "irc") -> bytes:
    alpn = ALPN_BY_PROFILE[profile]
    alpn_wire = bytes((len(alpn),)) + alpn.encode("ascii")
    params: list[tuple[int, bytes]] = [(1, alpn_wire), (3, struct.pack("!H", port))]
    if ech_list is not None:
        params.append((5, ech_list))
    rr_type = 65 if profile == "https" else DNS_SVCB
    return rr(b"\xc0\x0c", rr_type, ttl, svcb_wire(1, target, tuple(params)))


def answer_packet(question: Question, request: bytes, answers: tuple[bytes, ...] = (),
                  authority: tuple[bytes, ...] = (), *, flags: int = ANSWER_FLAGS,
                  malformed_tail: bytes = b"") -> bytes:
    qend = 12 + len(question.encoded)
    if request[12:qend] != question.encoded:
        raise RuntimeError("internal local DNS question boundary mismatch")
    header = struct.pack("!HHHHHH", question.identifier, flags, 1, len(answers), len(authority), 0)
    return header + question.encoded + b"".join(answers) + b"".join(authority) + malformed_tail


def soa_rr(question_name: str) -> bytes:
    rdata = wire_name("ns.resolver.test") + wire_name("hostmaster.resolver.test") + struct.pack(
        "!IIIII", 7, 300, 60, 3600, SOA_TTL
    )
    return rr(question_name, 6, SOA_TTL, rdata)


class DoTServer:
    """One loopback TLS 1.3 DoT server with strict query and frame capture."""

    def __init__(self, cert: Path, key: Path, ech_list: bytes, endpoint_port: int,
                 *, fault: str | None = None, no_alpn: bool = False,
                 fragment: bool = True, profile: str = "irc", ttl: int = TTL):
        self.cert = cert
        self.key = key
        self.ech_list = ech_list
        self.endpoint_port = endpoint_port
        self.fault = fault
        self.fragment = fragment
        self.ttl = ttl
        ech.check(profile in ALPN_BY_PROFILE, "invalid local DoT profile")
        self.profile = profile
        self.profile_owner = "localhost" if profile == "https" else ROOT_OWNER
        self.profile_svcb_type = 65 if profile == "https" else DNS_SVCB
        self.expected_questions = [
            (self.profile_owner, self.profile_svcb_type, DNS_IN),
            (ALIAS_NAME, self.profile_svcb_type, DNS_IN),
            (SERVICE_NAME, DNS_A, DNS_IN),
            (SERVICE_NAME, DNS_AAAA, DNS_IN),
        ]
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(str(cert), str(key))
        self.context.set_alpn_protocols(["http/1.1"] if no_alpn else ["dot"])
        self.context.set_servername_callback(self._capture_sni)

        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]

        self.questions: list[tuple[str, int, int]] = []
        self.query_flags: list[int] = []
        self.connection_count = 0
        self.tls_version: str | None = None
        self.selected_alpn: str | None = None
        self.server_name: str | None = None
        self.close_notify_attempted = False
        self.close_notify_acknowledged = False
        self.close_notify_peer_closed = False
        self.close_notify_timed_out = False
        self.handshake_errors: list[str] = []
        self.errors: list[str] = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, name="armor-local-dot", daemon=True)

    def _capture_sni(self, _socket, server_name: str | None, _context) -> None:
        self.server_name = server_name

    def start(self) -> "DoTServer":
        self.thread.start()
        return self

    @staticmethod
    def _recv_exact(sock: ssl.SSLSocket, length: int, *, allow_initial_eof: bool = False) -> bytes | None:
        result = bytearray()
        while len(result) < length:
            chunk = sock.recv(length - len(result))
            if not chunk:
                if allow_initial_eof and not result:
                    return None
                raise RuntimeError("truncated DNS-over-TLS frame")
            result.extend(chunk)
        return bytes(result)

    def _send_frame(self, conn: ssl.SSLSocket, payload: bytes) -> None:
        frame = struct.pack("!H", len(payload)) + payload
        if not self.fragment:
            conn.sendall(frame)
            return
        cursor = 0
        for size in FRAGMENT_PATTERN:
            if cursor >= len(frame):
                break
            conn.sendall(frame[cursor:cursor + size])
            cursor += size
            time.sleep(0.002)
        while cursor < len(frame):
            conn.sendall(frame[cursor:cursor + 11])
            cursor += 11

    def _response(self, question: Question, request: bytes, index: int) -> bytes:
        fault = self.fault
        flags = ANSWER_FLAGS
        if fault == "missing_ad_hop" and question.name == ROOT_OWNER:
            flags &= ~0x0020
        if fault == "missing_ad_address" and question.qtype == DNS_A:
            flags &= ~0x0020

        if question.qtype == self.profile_svcb_type and question.name == self.profile_owner:
            if fault == "wrong_owner":
                owner = wire_name("wrong-owner.test")
            else:
                owner = b"\xc0\x0c"
            alias = rr(owner, self.profile_svcb_type, self.ttl, svcb_wire(0, ALIAS_NAME, ()))
            return answer_packet(question, request, (alias,), flags=flags)

        if question.qtype == self.profile_svcb_type and question.name == ALIAS_NAME:
            if fault == "alias_loop":
                loop = rr(b"\xc0\x0c", self.profile_svcb_type, TTL, svcb_wire(0, ALIAS_NAME, ()))
                return answer_packet(question, request, (loop,), flags=flags)
            if fault == "malformed_svcb":
                broken = rr(b"\xc0\x0c", self.profile_svcb_type, TTL, b"\x00", declared_length=9)
                return answer_packet(question, request, (broken,), flags=flags)
            record = service_rr(
                self.endpoint_port,
                None if fault == "absent_ech" else self.ech_list,
                ttl=0 if fault == "zero_ttl" else self.ttl,
                profile=self.profile,
            )
            return answer_packet(question, request, (record,), flags=flags)

        if question.qtype == DNS_A and question.name == SERVICE_NAME:
            if fault == "malformed_address":
                broken = rr(b"\xc0\x0c", DNS_A, TTL, b"\x7f\x00\x00", declared_length=4)
                return answer_packet(question, request, (broken,), flags=flags)
            address = rr(b"\xc0\x0c", DNS_A, self.ttl, socket.inet_aton("127.0.0.1"))
            return answer_packet(question, request, (address,), flags=flags)

        if question.qtype == DNS_AAAA and question.name == SERVICE_NAME:
            return answer_packet(question, request, (), (soa_rr(SERVICE_NAME),), flags=flags)

        if fault == "malformed_header":
            return b"\x00\x00\x81"
        return answer_packet(question, request, flags=flags)

    def _serve_connection(self, raw: socket.socket) -> None:
        raw.settimeout(7)
        try:
            with self.context.wrap_socket(raw, server_side=True) as conn:
                self.tls_version = conn.version()
                self.selected_alpn = conn.selected_alpn_protocol()
                conn.settimeout(7)
                index = 0
                while not self.stop.is_set():
                    prefix = self._recv_exact(conn, 2, allow_initial_eof=True)
                    if prefix is None:
                        return
                    size = int.from_bytes(prefix, "big")
                    if size == 0:
                        raise RuntimeError("zero-length DNS-over-TLS request frame")
                    packet = self._recv_exact(conn, size)
                    assert packet is not None
                    question = parse_question(packet)
                    self.questions.append((question.name, question.qtype, question.qclass))
                    self.query_flags.append(question.flags)
                    response = self._response(question, packet, index)
                    index += 1
                    self._send_frame(conn, response)
                    if question.qtype == DNS_AAAA and question.name == SERVICE_NAME:
                        # Send the authenticated final NODATA frame, then
                        # initiate TLS shutdown immediately. The DoT client
                        # must retain the complete answer if close_notify is
                        # coalesced into the same underlying socket read.
                        self.close_notify_attempted = True
                        conn.settimeout(0.5)
                        try:
                            unwrapped = conn.unwrap()
                        except socket.timeout:
                            self.close_notify_timed_out = True
                        except (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError):
                            # Some clients close the TCP stream after consuming
                            # the last response instead of waiting for the
                            # resolver's close_notify acknowledgement.
                            self.close_notify_peer_closed = True
                        except ssl.SSLZeroReturnError:
                            self.close_notify_acknowledged = True
                        else:
                            self.close_notify_acknowledged = True
                            unwrapped.close()
                        return
                    if len(self.questions) >= 12:
                        return
        except (ssl.SSLError, OSError, RuntimeError) as exc:
            if isinstance(exc, ssl.SSLError) and not self.questions:
                self.handshake_errors.append(type(exc).__name__)
            elif not self.stop.is_set():
                self.errors.append(type(exc).__name__)

    def _serve(self) -> None:
        last_activity: float | None = None
        while not self.stop.is_set():
            try:
                raw, _peer = self.listener.accept()
            except socket.timeout:
                if self.connection_count and last_activity is not None and time.monotonic() - last_activity >= 0.5:
                    return
                continue
            except OSError:
                return
            self.connection_count += 1
            if self.connection_count > 1:
                raw.close()
                last_activity = time.monotonic()
                continue
            self._serve_connection(raw)
            last_activity = time.monotonic()

    def close(self) -> None:
        self.stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self.thread.join(timeout=2)

    def __enter__(self) -> "DoTServer":
        return self.start()

    def __exit__(self, _kind, _value, _traceback) -> None:
        self.close()


class SentinelOrigin:
    """A selected endpoint that records any forbidden non-ECH connection."""

    def __init__(self, port: int | None = None):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port or 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.accepted = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, name="armor-sentinel-origin", daemon=True)

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.accepted += 1
            conn.close()

    def __enter__(self) -> "SentinelOrigin":
        self.thread.start()
        return self

    def __exit__(self, _kind, _value, _traceback) -> None:
        time.sleep(0.05)
        self.stop.set()
        self.listener.close()
        self.thread.join(timeout=1)


class DelayedOriginProxy:
    """Delay the first origin TLS flight after a real loopback accept."""

    def __init__(self, upstream_port: int, delay: float):
        self.upstream_port = upstream_port
        self.delay = delay
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(12)
        self.port = self.listener.getsockname()[1]
        self.accepted = 0
        self.upstream_connected = False
        self.response_delayed = False
        self.delay_started_at: float | None = None
        self.delay_finished_at: float | None = None
        self.stop = threading.Event()
        self.connections: list[socket.socket] = []
        self.thread = threading.Thread(target=self._serve, name="armor-delayed-origin", daemon=True)

    def _pump(self, source: socket.socket, destination: socket.socket, delay_first: bool) -> None:
        first = True
        try:
            while not self.stop.is_set():
                data = source.recv(65536)
                if not data:
                    try:
                        destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return
                if first and delay_first:
                    first = False
                    self.delay_started_at = time.monotonic()
                    time.sleep(self.delay)
                    self.delay_finished_at = time.monotonic()
                    self.response_delayed = True
                destination.sendall(data)
        except (OSError, socket.timeout):
            return

    def _serve(self) -> None:
        try:
            client, _peer = self.listener.accept()
        except OSError:
            return
        self.accepted += 1
        self.connections.append(client)
        try:
            client.settimeout(12)
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=3)
            self.connections.append(upstream)
            self.upstream_connected = True
            upstream.settimeout(12)
            client_to_origin = threading.Thread(
                target=self._pump,
                args=(client, upstream, False),
                name="armor-delayed-origin-upstream",
                daemon=True,
            )
            client_to_origin.start()
            self._pump(upstream, client, True)
            client_to_origin.join(timeout=1)
        except OSError:
            return
        finally:
            for conn in self.connections:
                try:
                    conn.close()
                except OSError:
                    pass

    def __enter__(self) -> "DelayedOriginProxy":
        self.thread.start()
        return self

    def __exit__(self, _kind, _value, _traceback) -> None:
        self.stop.set()
        self.listener.close()
        for conn in self.connections:
            try:
                conn.close()
            except OSError:
                pass
        self.thread.join(timeout=2)


def client_command(armor: Path, qemu: str | None, dot_port: int, resolver_ca: Path,
                   origin_ca: Path, profile: str = "irc") -> tuple[str, ...]:
    runner = (qemu,) if qemu else ()
    return runner + (
        str(armor), "s_client", "-connect", "localhost:443", "-CAfile", str(origin_ca),
        "-groups", ech.GROUP, "-require-mldsa", "-require-mldsa-issuers", "-alpn", ALPN_BY_PROFILE[profile],
        "-ech-dot", f"127.0.0.1:{dot_port}", "-ech-resolver-name", RESOLVER_NAME,
        "-ech-resolver-ca", str(resolver_ca), "-ech-service", profile, "-json",
    )


def safe_excerpt(output: str, private_values: tuple[str, ...]) -> str:
    redacted = output
    for value in sorted(
        {PRIVATE_NAME, RESOLVER_NAME, ALIAS_NAME, SERVICE_NAME, "127.0.0.1",
         "/home/kain/onyx-server", *private_values},
        key=len,
        reverse=True,
    ):
        if value:
            redacted = redacted.replace(value, "<private>")
    if len(redacted) <= 2200:
        return redacted
    return redacted[:700] + "\n...\n" + redacted[-1400:]


def run_client(armor: Path, qemu: str | None, dot: DoTServer, resolver_ca: Path,
               origin_ca: Path, *, expect_success: bool, private_values: tuple[str, ...] = (),
               profile: str = "irc",
               expected_diagnostic: tuple[str, str] | None = None) -> dict | None:
    command = client_command(armor, qemu, dot.port, resolver_ca, origin_ca, profile)
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
            text=True,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Armor DoT client did not complete its bounded loopback run") from exc

    if expect_success:
        ech.check(result.returncode == 0 and result.stderr == "" and
                  result.stdout.endswith("\n") and result.stdout.count("\n") == 1,
                  "Armor DoT client did not emit one successful JSON session",
                  f"exit={result.returncode}; stdout_bytes={len(result.stdout)}; stderr_bytes={len(result.stderr)}\n"
                  f"{safe_excerpt(result.stderr, private_values)}")
        try:
            value = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Armor DoT client returned malformed success JSON") from exc
        ech.check(type(value) is dict and json.dumps(value, separators=(",", ":")) + "\n" == result.stdout,
                  "Armor DoT client did not return compact session JSON")
        return value

    ech.check(result.returncode == 1 and not result.stdout and result.stderr.endswith("\n") and
              result.stderr.count("\n") == 1,
              "Armor DoT refusal did not return one bounded diagnostic",
              f"exit={result.returncode}; stdout_bytes={len(result.stdout)}; stderr_bytes={len(result.stderr)}")
    diagnostic = result.stderr
    try:
        value = ech.check_diagnostic(result, exit_code=1)
    except RuntimeError as exc:
        raise RuntimeError("Armor DoT refusal diagnostic violated the shared JSON contract") from exc
    if expected_diagnostic is not None:
        ech.check((value.get("stage"), value.get("class")) == expected_diagnostic,
                  "Armor DoT refusal had an unexpected diagnostic classification",
                  repr((value.get("stage"), value.get("class"))))
    for private in (PRIVATE_NAME, RESOLVER_NAME, ALIAS_NAME, SERVICE_NAME, "127.0.0.1", *private_values):
        if private:
            ech.check(private not in diagnostic, "Armor DoT diagnostic leaked private input")
    return value


def check_success(report: dict, *, hello_retry_request: bool = False, alpn: str = "irc") -> None:
    ech.check(report.get("cipher", {}).get("name") == ech.SUITES[0],
              "DoT ECH endpoint negotiated an unexpected cipher", repr(report.get("cipher")))
    ech.check_session_json(
        report,
        "mldsa65",
        ech.SUITES[0],
        group=ech.GROUP,
        group_id=0x11EC,
        alpn=alpn,
        ech_accepted=True,
        hello_retry_request=hello_retry_request,
    )
    ech.check(report.get("proof_source") == "x509", "DoT ECH endpoint did not use X.509 proof", repr(report))
    ech.check(report.get("certificate", {}).get("issuer_signature_ids") == [0x0905],
              "DoT ECH endpoint issuer was not ML-DSA-65", repr(report.get("certificate")))


def check_dot_success(dot: DoTServer, *, label: str) -> None:
    ech.check(dot.connection_count == 1, f"{label}: expected one persistent DoT TLS session",
              f"connections={dot.connection_count}")
    ech.check(dot.server_name == RESOLVER_NAME, f"{label}: wrong DoT TLS resolver name",
              repr(dot.server_name))
    ech.check(dot.tls_version == "TLSv1.3", f"{label}: resolver session was not TLS 1.3",
              repr(dot.tls_version))
    ech.check(dot.selected_alpn == "dot", f"{label}: DoT ALPN was not negotiated",
              repr(dot.selected_alpn))
    ech.check(dot.query_flags == [QUERY_FLAGS] * 4, f"{label}: queries did not carry exact RD+AD flags",
              repr(dot.query_flags))
    ech.check(dot.questions == dot.expected_questions, f"{label}: wrong authenticated DNS question order",
              repr(dot.questions))
    ech.check(dot.close_notify_attempted, f"{label}: resolver did not close TLS after the final answer")
    ech.check(dot.close_notify_acknowledged or dot.close_notify_peer_closed,
              f"{label}: close_notify was not followed by client shutdown",
              f"acknowledged={dot.close_notify_acknowledged}; peer_closed={dot.close_notify_peer_closed}; "
              f"timed_out={dot.close_notify_timed_out}")
    ech.check(not dot.errors and not dot.handshake_errors, f"{label}: DoT server observed a protocol error",
              repr(dot.errors + dot.handshake_errors))


def check_refusal(dot: DoTServer, sentinel: SentinelOrigin, *, label: str,
                  expected_questions: tuple[tuple[str, int, int], ...] | None = None,
                  allow_repeat_alias: bool = False) -> None:
    time.sleep(0.05)
    ech.check(sentinel.accepted == 0, f"{label}: refusal contacted the origin endpoint",
              f"origin_accepts={sentinel.accepted}")
    if expected_questions is not None:
        if allow_repeat_alias:
            ech.check(dot.questions[:len(expected_questions)] == list(expected_questions) and
                      all(question == (ALIAS_NAME, DNS_SVCB, DNS_IN) for question in dot.questions[len(expected_questions):]),
                      f"{label}: alias-loop query path was unexpected", repr(dot.questions))
            ech.check(len(dot.questions) <= 9, f"{label}: alias loop was not bounded", repr(dot.questions))
        else:
            ech.check(dot.questions == list(expected_questions), f"{label}: unexpected resolver query path",
                      repr(dot.questions))
    ech.check(all(flags == QUERY_FLAGS for flags in dot.query_flags),
              f"{label}: a DNS query did not carry exact RD+AD flags", repr(dot.query_flags))


@contextlib.contextmanager
def origin_server(openssl: str, work: Path, cert: Path, key: Path, ech_pem: Path,
                  accepts: int, label: str, alpn: str = "irc"):
    address = ech.address()
    log = work / f"{label}.origin.log"
    manager = ech.process(
        log,
        openssl,
        "s_server",
        "-accept",
        address,
        "-www",
        "-tls1_3",
        "-cert",
        cert,
        "-key",
        key,
        "-groups",
        ech.GROUP,
        "-ciphersuites",
        ech.SUITES[0],
        "-alpn",
        alpn,
        "-ech_key",
        ech_pem,
        "-naccept",
        str(accepts),
    )
    server = manager.__enter__()
    try:
        ech.until(server, log, b"ACCEPT")
        yield address, server, log
        try:
            status = server.wait(timeout=12)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{label}: OpenSSL endpoint did not observe {accepts} TLS connections") from exc
        ech.check(status == 0, f"{label}: OpenSSL endpoint exited unsuccessfully", f"exit={status}")
    finally:
        manager.__exit__(None, None, None)


def sensitive_values(*paths_and_ports: Path | int) -> tuple[str, ...]:
    values = []
    for item in paths_and_ports:
        values.append(str(item))
    return tuple(values)


def run_success_case(armor: Path, qemu: str | None, openssl: str, work: Path,
                     resolver_cert: Path, resolver_key: Path, resolver_ca: Path,
                     origin_cert: Path, origin_key: Path, origin_ca: Path,
                     ech_pem: Path, ech_list: bytes, *, accepts: int,
                     label: str, profile: str = "irc") -> int:
    alpn = ALPN_BY_PROFILE[profile]
    with origin_server(openssl, work, origin_cert, origin_key, ech_pem, accepts, label, alpn) as (origin_addr, _srv, _log):
        origin_port = int(origin_addr.rsplit(":", 1)[1])
        with DoTServer(resolver_cert, resolver_key, ech_list, origin_port, profile=profile) as dot:
            report = run_client(
                armor,
                qemu,
                dot,
                resolver_ca,
                origin_ca,
                expect_success=True,
                private_values=sensitive_values(resolver_cert, resolver_key, resolver_ca, origin_ca),
                profile=profile,
            )
            assert report is not None
            check_success(report, alpn=alpn)
            check_dot_success(dot, label=label)
        return origin_port


def ed25519_authority(openssl: str, work: Path, stem: str):
    cert, key = work / f"{stem}.ca.pem", work / f"{stem}.ca.key"
    ech.run(openssl, "genpkey", "-algorithm", "Ed25519", "-out", key)
    ech.run(
        openssl,
        "req",
        "-x509",
        "-new",
        "-key",
        key,
        "-out",
        cert,
        "-days",
        "2",
        "-subj",
        f"/CN=Armor {stem} interop CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    return cert, key


def make_resolver_fixture(openssl: str, work: Path):
    resolver_ca = ech.authority(openssl, work, "Ed25519")
    resolver_cert = ech.named_leaf(
        openssl, work, "Ed25519", resolver_ca, "dot-resolver", RESOLVER_NAME
    )
    wrong_name_cert = ech.named_leaf(
        openssl, work, "Ed25519", resolver_ca, "dot-wrong-name", "wrong-resolver.test"
    )
    rogue_ca = ed25519_authority(openssl, work, "dot-rogue")
    rogue_cert = ech.named_leaf(
        openssl, work, "Ed25519", rogue_ca, "dot-untrusted", RESOLVER_NAME
    )
    return resolver_ca, resolver_cert, wrong_name_cert, rogue_cert


def make_origin_fixture(openssl: str, work: Path):
    origin_ca = ech.authority(openssl, work, "ML-DSA-65")
    origin_cert = ech.named_leaf(
        openssl,
        work,
        "ML-DSA-65",
        origin_ca,
        "dot-origin",
        ech.PUBLIC_NAME,
        additional_names=(PRIVATE_NAME,),
    )
    return origin_ca, origin_cert


def run_ttl_expiry_case(armor: Path, qemu: str | None, openssl: str, work: Path,
                        resolver_cert: Path, resolver_key: Path, resolver_ca: Path,
                        origin_cert: Path, origin_key: Path, origin_ca: Path,
                        ech_pem: Path, ech_list: bytes) -> None:
    # Same authenticated origin and delayed flight. Change only the published
    # lifetime, so a timeout or a failed TLS exchange cannot pass as expiry.
    delay_seconds = 6.5
    for ttl_seconds, valid in ((600, True), (5, False)):
        with origin_server(openssl, work, origin_cert, origin_key, ech_pem, 1,
                           f"DoT delayed origin {ttl_seconds}") as (origin_addr, _server, _log):
            upstream_port = int(origin_addr.rsplit(":", 1)[1])
            with DelayedOriginProxy(upstream_port, delay_seconds) as origin:
                with DoTServer(resolver_cert, resolver_key, ech_list, origin.port,
                               ttl=ttl_seconds) as dot:
                    diagnostic = run_client(
                        armor,
                        qemu,
                        dot,
                        resolver_ca,
                        origin_ca,
                        expect_success=valid,
                        expected_diagnostic=None if valid else ("verification", "trust"),
                        private_values=sensitive_values(
                            resolver_cert, resolver_key, resolver_ca, origin_ca,
                            origin.port, upstream_port,
                        ),
                    )
                    if valid:
                        check_success(diagnostic)
                    check_dot_success(dot, label=f"delayed publication {ttl_seconds}")
                ech.check(origin.accepted == 1 and origin.upstream_connected,
                          "TTL fixture did not reach its selected delayed origin",
                          f"proxy_accepts={origin.accepted}; upstream_connected={origin.upstream_connected}; "
                          f"diagnostic={(diagnostic or {}).get('stage')}/"
                          f"{(diagnostic or {}).get('class')}")
                ech.check(origin.response_delayed and origin.delay_started_at is not None and
                          origin.delay_finished_at is not None and
                          origin.delay_finished_at - origin.delay_started_at >= delay_seconds,
                          "TTL fixture did not hold the origin TLS flight for the specified delay",
                          f"delayed={origin.response_delayed}")


def run_refusal_case(armor: Path, qemu: str | None, work: Path,
                     resolver_cert: Path, resolver_key: Path, resolver_ca: Path,
                     origin_ca: Path, ech_list: bytes, label: str, *, fault: str | None = None,
                     no_alpn: bool = False, cert: Path | None = None,
                     cert_key: Path | None = None,
                     expected_questions: tuple[tuple[str, int, int], ...] | None = None,
                     allow_repeat_alias: bool = False) -> None:
    with SentinelOrigin() as sentinel:
        dot_cert = cert or resolver_cert
        dot_key = cert_key or resolver_key
        with DoTServer(dot_cert, dot_key, ech_list, sentinel.port,
                       fault=fault, no_alpn=no_alpn) as dot:
            run_client(
                armor,
                qemu,
                dot,
                resolver_ca,
                origin_ca,
                expect_success=False,
                private_values=sensitive_values(
                    dot_cert, dot_key, resolver_ca, origin_ca, sentinel.port, dot.port
                ),
            )
            check_refusal(
                dot,
                sentinel,
                label=label,
                expected_questions=expected_questions,
                allow_repeat_alias=allow_repeat_alias,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--armor", type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu", default=None, help="optional runner for a cross-compiled Armor binary")
    args = parser.parse_args()
    armor = args.armor.resolve()
    qemu = str(Path(args.qemu).resolve()) if args.qemu else None
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    ech.check(ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.9"),
              "DoT interop requires Python ssl linked with OpenSSL 3.5.9",
              ssl.OPENSSL_VERSION)
    openssl_version = ech.run(openssl, "version").strip()
    ech.check(openssl_version.startswith("OpenSSL 4.1.1"),
              "DoT ECH interop requires OpenSSL 4.1.1 for its endpoint and ECH fixtures",
              openssl_version)
    ech.run(openssl, "list", "-tls-signature-algorithms", expect=("mldsa65",))
    ech.run(openssl, "list", "-all-tls-groups", expect=(ech.GROUP,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-ech-dot-", dir=cache) as temp:
            work = Path(temp)
            resolver_ca, resolver_identity, wrong_name_identity, rogue_identity = make_resolver_fixture(
                openssl, work
            )
            origin_ca, origin_identity = make_origin_fixture(openssl, work)
            ca_file = resolver_ca[0]
            origin_ca_file = origin_ca[0]
            used_ids: set[int] = set()
            current_pem, _current_raw_path, current_list, _current_id = ech.unique_openssl_ech_config(
                openssl, work, ech.HPKE_SUITES[0][0], "dot-current", used_ids
            )
            old_pem, _old_raw_path, old_list, _old_id = ech.unique_openssl_ech_config(
                openssl, work, ech.HPKE_SUITES[0][0], "dot-stale", used_ids
            )

            direct_port = run_success_case(
                armor,
                qemu,
                openssl,
                work,
                resolver_identity[0],
                resolver_identity[1],
                ca_file,
                origin_identity[0],
                origin_identity[1],
                origin_ca_file,
                current_pem,
                current_list,
                accepts=1,
                label="DoT alias direct ECH",
            )
            print("PASS authenticated DoT AliasMode, fragmented frames, A/AAAA order and direct ECH")

            # A stale but authenticated publication points to the current
            # endpoint. The first outer ClientHello is rejected, then the
            # ECH retry config must be used once at the same selected port.
            with origin_server(
                openssl,
                work,
                origin_identity[0],
                origin_identity[1],
                current_pem,
                2,
                "DoT stale ECH retry",
            ) as (retry_addr, _server, _log):
                retry_port = int(retry_addr.rsplit(":", 1)[1])
                ech.check(retry_port != direct_port, "stale ECH fixture reused its direct endpoint port")
                with DoTServer(resolver_identity[0], resolver_identity[1], old_list, retry_port) as dot:
                    report = run_client(armor, qemu, dot, ca_file, origin_ca_file,
                                        expect_success=True,
                                        private_values=sensitive_values(ca_file, origin_ca_file, retry_port))
                    assert report is not None
                    check_success(report)
                    check_dot_success(dot, label="stale authenticated ECH retry")
            print("PASS authenticated stale ECH publication, one retry on the same selected endpoint")

            # A replacement publication advertises a different endpoint port.
            # Only the newly selected port hosts a valid ECH listener; the old
            # endpoint is a sentinel and must receive no connection.
            with SentinelOrigin(retry_port) as old_endpoint:
                with origin_server(
                    openssl,
                    work,
                    origin_identity[0],
                    origin_identity[1],
                    current_pem,
                    1,
                    "DoT replacement endpoint",
                ) as (replacement_addr, _server, _log):
                    replacement_port = int(replacement_addr.rsplit(":", 1)[1])
                    ech.check(replacement_port != old_endpoint.port,
                              "replacement endpoint fixture reused the old port")
                    with DoTServer(resolver_identity[0], resolver_identity[1], current_list,
                                   replacement_port) as dot:
                        report = run_client(armor, qemu, dot, ca_file, origin_ca_file,
                                            expect_success=True,
                                            private_values=sensitive_values(ca_file, origin_ca_file,
                                                                            old_endpoint.port, replacement_port))
                        assert report is not None
                        check_success(report)
                        check_dot_success(dot, label="replacement endpoint port")
                time.sleep(0.05)
                ech.check(old_endpoint.accepted == 0,
                          "replacement publication contacted the previous endpoint port",
                          f"old_endpoint_accepts={old_endpoint.accepted}")
            print("PASS replacement publication and changed ServiceMode endpoint port")

            run_success_case(
                armor,
                qemu,
                openssl,
                work,
                resolver_identity[0],
                resolver_identity[1],
                ca_file,
                origin_identity[0],
                origin_identity[1],
                origin_ca_file,
                current_pem,
                current_list,
                accepts=1,
                label="DoT HTTPS profile",
                profile="https",
            )
            print("PASS optional authenticated DoT HTTPS/SVCB profile with h2")

            run_ttl_expiry_case(
                armor,
                qemu,
                openssl,
                work,
                resolver_identity[0],
                resolver_identity[1],
                ca_file,
                origin_identity[0],
                origin_identity[1],
                origin_ca_file,
                current_pem,
                current_list,
            )
            print("PASS authenticated SVCB/address TTL expiry during a delayed origin handshake")

            # Authenticated failures must stop before the origin. The target
            # port is a local sentinel for every case, including TLS trust and
            # identity failures that stop before the first DNS question.
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "missing AD on SVCB hop", fault="missing_ad_hop",
                expected_questions=((ROOT_OWNER, DNS_SVCB, DNS_IN),),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "missing AD on address answer", fault="missing_ad_address",
                expected_questions=tuple(EXPECTED_QUESTIONS[:3]),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "resolver name mismatch", cert=wrong_name_identity[0],
                cert_key=wrong_name_identity[1], expected_questions=(),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "resolver certificate trust failure",
                cert=rogue_identity[0], cert_key=rogue_identity[1], expected_questions=(),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "DoT without dot ALPN", no_alpn=True,
                expected_questions=(),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "zero TTL SVCB record", fault="zero_ttl",
                expected_questions=(
                    (ROOT_OWNER, DNS_SVCB, DNS_IN), (ALIAS_NAME, DNS_SVCB, DNS_IN),
                ),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "SVCB alias loop", fault="alias_loop",
                expected_questions=((ROOT_OWNER, DNS_SVCB, DNS_IN), (ALIAS_NAME, DNS_SVCB, DNS_IN)),
                allow_repeat_alias=True,
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "wrong SVCB answer owner", fault="wrong_owner",
                expected_questions=((ROOT_OWNER, DNS_SVCB, DNS_IN),),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "malformed SVCB answer", fault="malformed_svcb",
                expected_questions=((ROOT_OWNER, DNS_SVCB, DNS_IN), (ALIAS_NAME, DNS_SVCB, DNS_IN)),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "malformed A answer", fault="malformed_address",
                expected_questions=tuple(EXPECTED_QUESTIONS[:3]),
            )
            run_refusal_case(
                armor, qemu, work, resolver_identity[0], resolver_identity[1], ca_file,
                origin_ca_file, current_list, "absent ECH service parameter", fault="absent_ech",
                expected_questions=((ROOT_OWNER, DNS_SVCB, DNS_IN), (ALIAS_NAME, DNS_SVCB, DNS_IN)),
            )
            print("PASS fail-closed DoT authentication, AD, owner, alias, TTL, SVCB and address refusals")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ssl.SSLError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor ECH DoT interop: {exc}")
