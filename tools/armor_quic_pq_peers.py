#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accept the Onyx QUIC PQ issuer path with OpenSSL and curl peers.

The driver builds the native QUIC test server and a disposable ML-DSA-65 root,
ML-DSA-44 intermediate, and deterministic Ed25519 leaf. Each OpenSSL/curl and
direct/Retry case gets a fresh server process. All generated data and build
output stay under a private temporary directory in ``.zig-cache``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time

import armor_mldsa_client_interop as trace_parser
import armor_mldsa_sign_interop as mldsa
import armor_quic_pq_interop as fixture_driver

ROOT = Path(__file__).resolve().parents[1]
SIGALGS = "ed25519:mldsa44:mldsa65"
EXPECTED_CERTIFICATE_VERIFY_SCHEME = 0x0807
EXPECTED_ISSUER_SCHEMES = {0x0904, 0x0905}
EXPECTED_GROUP_ID = 4588
SERVER_READY_TIMEOUT = 15
PEER_TIMEOUT = 35
SERVER_EXIT_TIMEOUT = 10
OPENSSL_VERSION_RE = re.compile(r"^OpenSSL (?:3\.5\.9|4\.1\.1)(?:\s|$)")


@dataclass(frozen=True)
class V1Packet:
    kind: str
    source_cid: bytes
    packet_bytes: int
    initial_token_bytes: int = 0


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    require(offset < len(data), "QUIC variable integer was truncated")
    first = data[offset]
    width = 1 << (first >> 6)
    require(offset + width <= len(data), "QUIC variable integer payload was truncated")
    value = first & 0x3F
    for byte in data[offset + 1:offset + width]:
        value = (value << 8) | byte
    return value, offset + width


def parse_v1_datagram(data: bytes) -> list[V1Packet]:
    """Walk v1 long-header boundaries; short headers and Retry are terminal."""
    packets: list[V1Packet] = []
    offset = 0
    while offset < len(data):
        packet_start = offset
        first = data[offset]
        if (first & 0x80) == 0:
            packets.append(V1Packet("short", b"", len(data) - packet_start))
            break
        require(offset + 5 <= len(data), "QUIC long header version was truncated")
        version = int.from_bytes(data[offset + 1:offset + 5], "big")
        if version != 1:
            packets.append(V1Packet("other", b"", len(data) - packet_start))
            break

        packet_type = (first >> 4) & 0x03
        offset += 5
        dcid_length = data[offset]
        offset += 1
        require(dcid_length <= 20 and offset + dcid_length + 1 <= len(data), "QUIC DCID was malformed")
        offset += dcid_length
        scid_length = data[offset]
        offset += 1
        require(scid_length <= 20 and offset + scid_length <= len(data), "QUIC SCID was malformed")
        source_cid = data[offset:offset + scid_length]
        offset += scid_length

        if packet_type == 3:
            packets.append(V1Packet("retry", source_cid, len(data) - packet_start))
            break

        token_length = 0
        if packet_type == 0:
            token_length, offset = read_varint(data, offset)
            require(offset + token_length <= len(data), "QUIC Initial token was truncated")
            offset += token_length
        packet_length, offset = read_varint(data, offset)
        require(packet_length > 0, "QUIC long-header packet had an empty protected payload")
        packet_end = offset + packet_length
        require(packet_end <= len(data), "QUIC long-header packet length exceeded its UDP datagram")

        kind = {0: "initial", 1: "zero_rtt", 2: "handshake"}[packet_type]
        packets.append(V1Packet(kind, source_cid, packet_end - packet_start, token_length))
        offset = packet_end
        if kind == "handshake":
            # QUIC permits a short-header packet after the long-header prefix;
            # the next loop iteration recognizes it as terminal.
            continue
    require(offset == len(data) or (packets and packets[-1].kind in ("short", "retry", "other")),
            "QUIC datagram had unparsed trailing bytes")
    return packets


class LoopbackLossRelay:
    """One-client IPv4 UDP relay that drops one server Handshake datagram."""

    def __init__(self, server_port: int):
        self.server_address = ("127.0.0.1", server_port)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.setblocking(False)
        bound = self.socket.getsockname()
        require(bound[0] == "127.0.0.1", "loss relay did not bind an IPv4 loopback address")
        self.address = ("127.0.0.1", bound[1])
        self.client_address: tuple[str, int] | None = None
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.error: str | None = None
        self.dropped_datagrams = 0
        self.dropped_datagram_bytes = 0
        self.dropped_handshake_packet_bytes = 0
        self.dropped_coalesced_initial_packets = 0
        self.dropped_source_cid: bytes | None = None
        self.forwarded_handshake_packets = 0
        self.forwarded_same_scid_handshake_packets = 0
        self.server_initial_only_datagrams = 0
        self.retry_wire_packets = 0
        self.client_initial_datagrams = 0
        self.client_token_initial_datagrams = 0
        self.client_repeat_initial_datagrams = 0
        self.post_drop_client_initial_datagrams = 0
        self.post_drop_client_token_initial_datagrams = 0
        self._seen_client_initials: set[bytes] = set()

    def start(self) -> None:
        require(self.thread is None, "loopback loss relay was started twice")
        self.thread = threading.Thread(target=self._run, name="armor-quic-loss-relay", daemon=False)
        self.thread.start()

    def _handle_client(self, data: bytes, source: tuple[str, int]) -> None:
        if source[0] != "127.0.0.1":
            raise RuntimeError("loss relay received a non-loopback client")
        if self.client_address is None:
            self.client_address = source
        elif source != self.client_address:
            raise RuntimeError("loss relay observed a second client endpoint")

        packets = parse_v1_datagram(data)
        initial_packets = [packet for packet in packets if packet.kind == "initial"]
        if initial_packets:
            self.client_initial_datagrams += 1
            if any(packet.initial_token_bytes > 0 for packet in initial_packets):
                self.client_token_initial_datagrams += 1
            if self.dropped_datagrams:
                self.post_drop_client_initial_datagrams += 1
                if any(packet.initial_token_bytes > 0 for packet in initial_packets):
                    self.post_drop_client_token_initial_datagrams += 1
            if data in self._seen_client_initials:
                self.client_repeat_initial_datagrams += 1
            self._seen_client_initials.add(data)

        sent = self.socket.sendto(data, self.server_address)
        require(sent == len(data), "loss relay did not forward a client datagram byte-for-byte")

    def _handle_server(self, data: bytes) -> None:
        if self.client_address is None:
            raise RuntimeError("server sent a datagram before the relay pinned its client")
        packets = parse_v1_datagram(data)
        retries = sum(packet.kind == "retry" for packet in packets)
        self.retry_wire_packets += retries
        handshakes = [packet for packet in packets if packet.kind == "handshake"]
        initials = [packet for packet in packets if packet.kind == "initial"]

        if not handshakes and initials:
            self.server_initial_only_datagrams += 1

        if handshakes and self.dropped_datagrams == 0:
            self.dropped_datagrams = 1
            self.dropped_datagram_bytes = len(data)
            self.dropped_handshake_packet_bytes = sum(packet.packet_bytes for packet in handshakes)
            self.dropped_coalesced_initial_packets = sum(
                packet.kind == "initial" for packet in packets[:packets.index(handshakes[0])]
            )
            self.dropped_source_cid = handshakes[0].source_cid
            # The received datagram contains Initial and Handshake packets. It is
            # dropped as one UDP unit, with every packet boundary accounted for.
            return

        if handshakes:
            if self.dropped_source_cid is None:
                raise RuntimeError("server Handshake packet was forwarded before the planned first drop")
            for packet in handshakes:
                if packet.source_cid != self.dropped_source_cid:
                    raise RuntimeError("forwarded server Handshake packet changed its source connection ID")
                self.forwarded_same_scid_handshake_packets += 1
            self.forwarded_handshake_packets += len(handshakes)

        sent = self.socket.sendto(data, self.client_address)
        require(sent == len(data), "loss relay did not forward a server datagram byte-for-byte")

    def _run(self) -> None:
        selector: selectors.BaseSelector | None = None
        try:
            selector = selectors.DefaultSelector()
            selector.register(self.socket, selectors.EVENT_READ)
            while True:
                events = selector.select(0.1)
                if not events and self.stop_event.is_set():
                    break
                for _key, _mask in events:
                    try:
                        data, source = self.socket.recvfrom(65535)
                    except BlockingIOError:
                        continue
                    if source == self.server_address:
                        self._handle_server(data)
                    else:
                        self._handle_client(data, source)
        except BaseException as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self.stop_event.set()
        finally:
            if selector is not None:
                selector.close()

    def stop(self) -> None:
        if self.thread is None:
            self.socket.close()
            return
        self.stop_event.set()
        self.thread.join(timeout=2)
        try:
            require(not self.thread.is_alive(), "loopback loss relay did not stop before timeout")
            require(self.error is None, self.error or "loopback loss relay failed")
        finally:
            self.socket.close()

    def check(self, mode: str) -> None:
        require(self.dropped_datagrams == 1, "loss relay did not drop exactly one server Handshake datagram")
        require(self.dropped_coalesced_initial_packets >= 1,
                "dropped server Handshake datagram did not include a preceding Initial packet")
        require(self.dropped_handshake_packet_bytes >= 512,
                f"dropped Handshake packet was too small: {self.dropped_handshake_packet_bytes} bytes")
        require(self.forwarded_handshake_packets >= 1,
                "loss relay forwarded no later server Handshake packet after the loss")
        require(self.forwarded_same_scid_handshake_packets == self.forwarded_handshake_packets,
                "later server Handshake packet did not preserve the dropped packet's SCID")
        if mode == "direct":
            require(self.retry_wire_packets == 0, "direct server unexpectedly emitted a QUIC Retry packet")
            require(self.client_token_initial_datagrams == 0,
                    "direct peer unexpectedly sent a token-bearing Initial datagram")
        else:
            require(self.retry_wire_packets >= 1, "Retry server emitted no QUIC Retry packet on the wire")
            require(self.client_token_initial_datagrams >= 1,
                    "peer did not return a token-bearing Initial after QUIC Retry")

    def summary(self, mode: str, peer: str) -> str:
        return (
            f"PASS loss {peer}/{mode}: dropped_datagram={self.dropped_datagram_bytes}B "
            f"dropped_handshake={self.dropped_handshake_packet_bytes}B "
            f"coalesced_initial={self.dropped_coalesced_initial_packets} "
            f"later_handshake={self.forwarded_handshake_packets} same_scid="
            f"{self.forwarded_same_scid_handshake_packets} retry_wire={self.retry_wire_packets} "
            f"token_initial={self.client_token_initial_datagrams} "
            f"server_initial_only={self.server_initial_only_datagrams} "
            f"post_drop_initial={self.post_drop_client_initial_datagrams} "
            f"post_drop_token_initial={self.post_drop_client_token_initial_datagrams} "
            f"repeated_initial={self.client_repeat_initial_datagrams}"
        )


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


def run_bounded(argv: tuple[str, ...], *, timeout: int, cwd: Path = ROOT) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("a local QUIC peer command did not complete") from exc


def build_server(args: argparse.Namespace, fixture: Path, work: Path) -> Path:
    server_source = ROOT / "tools" / "armor_quic_pq_server.zig"
    require(server_source.is_file(), "native armor_quic_pq_server Zig source is not available yet")
    binary = work / "server"
    local_cache = work / ".zig-cache"
    local_cache.mkdir(mode=0o700)
    global_cache = local_cache / "global"
    global_cache.mkdir(mode=0o700)
    command = (
        args.zig,
        "build-exe",
        "--cache-dir",
        str(local_cache),
        "--global-cache-dir",
        str(global_cache),
        f"-O{args.optimize}",
        "--dep",
        "onyx_server",
        "--dep",
        "fixture",
        "-Mroot=tools/armor_quic_pq_server.zig",
        "-Monyx_server=src/root.zig",
        f"-Mfixture={fixture}",
        f"-femit-bin={binary}",
    )
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Zig could not compile the native QUIC PQ server") from exc
    require(result.returncode == 0, "Zig compilation of the native QUIC PQ server failed")
    require(binary.is_file() and os.access(binary, os.X_OK), "Zig did not emit an executable QUIC PQ server")
    return binary


def launch_server(binary: Path, mode: str, work: Path) -> tuple[subprocess.Popen[bytes], int, bytes]:
    error_log = work / f"server-{mode}.stderr"
    proc: subprocess.Popen[bytes] | None = None
    selector: selectors.BaseSelector | None = None
    try:
        with error_log.open("wb") as stderr_file:
            proc = subprocess.Popen(
                (str(binary), mode),
                cwd=ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                bufsize=0,
            )
        assert proc.stdout is not None
        deadline = time.monotonic() + SERVER_READY_TIMEOUT
        captured = bytearray()
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        while b"\n" not in captured:
            if proc.poll() is not None:
                raise RuntimeError("native QUIC PQ server exited before publishing its loopback port")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise RuntimeError("native QUIC PQ server did not publish its port before timeout")
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError("native QUIC PQ server closed stdout before publishing its port")
            captured.extend(chunk)
        line, extra = bytes(captured).split(b"\n", 1)
        line += b"\n"
        match = re.fullmatch(rb"PORT=([0-9]{1,5})\n", line)
        require(match is not None, "native QUIC PQ server did not emit exactly PORT=<port>")
        port = int(match.group(1))
        require(1 <= port <= 65535, "native QUIC PQ server published an invalid port")
        require(not extra, "native QUIC PQ server emitted stdout before the peer completed")
        return proc, port, line
    except OSError as exc:
        if proc is not None:
            force_reap_server(proc)
        raise RuntimeError("native QUIC PQ server did not start") from exc
    except BaseException:
        if proc is not None:
            force_reap_server(proc)
        raise
    finally:
        if selector is not None:
            selector.close()


def force_reap_server(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.kill()
    try:
        proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def stop_server(proc: subprocess.Popen[bytes]) -> tuple[int, bytes]:
    try:
        if proc.stdin is not None:
            try:
                proc.stdin.write(b"x")
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
        stdout_rest, _stderr = proc.communicate(timeout=SERVER_EXIT_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        force_reap_server(proc)
        raise RuntimeError("native QUIC PQ server did not stop after its bounded stdin signal") from exc
    except BaseException:
        force_reap_server(proc)
        raise
    return proc.returncode if proc.returncode is not None else -1, stdout_rest


def expected_server_line(mode: str) -> bytes:
    tokens = 0 if mode == "direct" else 1
    return (
        f"PASS mode={mode} group={EXPECTED_GROUP_ID} full=1 resumed=0 early=0 tokens={tokens}\n"
    ).encode("ascii")


def client_hello_extensions(raw: bytes) -> dict[int, bytes]:
    hellos = trace_parser.handshake_blocks(raw, b">>>", b"ClientHello")
    require(len(hellos) == 1, "OpenSSL trace did not contain exactly one outgoing QUIC ClientHello")
    return trace_parser.parse_client_hello_extensions(
        trace_parser.handshake_body(hellos[0], 1),
    )


def check_openssl_trace(raw: bytes, leaf_der: Path, intermediate_der: Path) -> None:
    extensions = client_hello_extensions(raw)
    require(13 in extensions, "OpenSSL ClientHello omitted signature_algorithms")
    proof_schemes = set(trace_parser.parse_signature_scheme_list(extensions[13]))
    require(0x0807 in proof_schemes, "OpenSSL ClientHello did not offer Ed25519 CertificateVerify")
    certificate_algorithms = extensions.get(50, extensions[13])
    issuer_schemes = set(trace_parser.parse_signature_scheme_list(certificate_algorithms))
    require(EXPECTED_ISSUER_SCHEMES <= issuer_schemes,
            "OpenSSL ClientHello did not offer both ML-DSA-44 and ML-DSA-65 certificate signatures")

    certificates = trace_parser.handshake_blocks(raw, b"<<<", b"Certificate")
    require(len(certificates) == 1, "OpenSSL trace did not contain exactly one server Certificate")
    received_chain = trace_parser.certificate_from_tls13_body(
        trace_parser.handshake_body(certificates[0], 11),
    )
    require(received_chain == [leaf_der.read_bytes(), intermediate_der.read_bytes()],
            "server Certificate was not the exact leaf/intermediate DER chain with root omitted")

    proofs = trace_parser.handshake_blocks(raw, b"<<<", b"CertificateVerify")
    require(len(proofs) == 1, "OpenSSL trace did not contain exactly one server CertificateVerify")
    proof = trace_parser.handshake_body(proofs[0], 15)
    require(len(proof) >= 4, "server CertificateVerify was truncated")
    scheme = int.from_bytes(proof[:2], "big")
    signature_length = int.from_bytes(proof[2:4], "big")
    require(scheme == EXPECTED_CERTIFICATE_VERIFY_SCHEME and signature_length == 64 and
            len(proof) == 4 + signature_length,
            "server CertificateVerify was not a 64-byte Ed25519 signature")


def openssl_peer(
    openssl: str,
    port: int,
    root_pem: Path,
    leaf_der: Path,
    intermediate_der: Path,
    work: Path,
    case_name: str,
) -> None:
    trace = work / f"{case_name}.openssl.trace"
    args = (
        openssl,
        "s_client",
        "-quic",
        "-alpn",
        "h3",
        "-connect",
        f"127.0.0.1:{port}",
        "-servername",
        "quic.test",
        "-verify_hostname",
        "quic.test",
        "-verify_return_error",
        "-CAfile",
        str(root_pem),
        "-no-CApath",
        "-no-CAstore",
        "-msg",
        "-msgfile",
        str(trace),
        "-showcerts",
        "-no_ign_eof",
        "-sigalgs",
        SIGALGS,
        "-groups",
        "X25519MLKEM768",
    )
    result = run_bounded(args, timeout=PEER_TIMEOUT)
    require(result.returncode == 0, "OpenSSL QUIC peer failed strict chain/hostname verification")
    output = (result.stdout + result.stderr).decode("ascii", "replace")
    require("Verification: OK" in output, "OpenSSL did not report successful server verification")
    require("Verified peername: quic.test" in output, "OpenSSL did not report the verified quic.test name")
    require(trace.is_file(), "OpenSSL did not write its QUIC handshake trace")
    check_openssl_trace(trace.read_bytes(), leaf_der, intermediate_der)


def curl_peer(curl: Path, port: int, root_pem: Path, work: Path, case_name: str) -> None:
    body = work / f"{case_name}.curl.body"
    url = f"https://quic.test:{port}/"
    resolved = f"quic.test:{port}:127.0.0.1"
    args = (
        str(curl),
        "-q",
        "--noproxy",
        "*",
        "--http3-only",
        "--curves",
        "X25519MLKEM768",
        "--sigalgs",
        SIGALGS,
        "--resolve",
        resolved,
        "--cacert",
        str(root_pem),
        "--write-out",
        "%{http_version} %{response_code} %{ssl_verify_result}",
        "--output",
        str(body),
        url,
    )
    require("--insecure" not in args and "-k" not in args,
            "curl peer command contains an insecure certificate-verification option")
    result = run_bounded(args, timeout=PEER_TIMEOUT)
    require(result.returncode == 0, "curl QUIC peer failed strict chain/hostname verification")
    require(result.stdout == b"3 200 0", "curl did not report verified HTTP/3 status 200")
    require(body.is_file() and body.read_bytes() == b"onyx quic ok\n",
            "curl received an unexpected QUIC HTTP response body")


def run_case(
    binary: Path,
    mode: str,
    peer: str,
    args: argparse.Namespace,
    root: dict[str, Path],
    leaf: dict[str, Path],
    work: Path,
    *,
    loss: bool,
) -> None:
    name = f"{peer}-{mode}-{'loss' if loss else 'baseline'}"
    proc, port, ready_line = launch_server(binary, mode, work)
    relay: LoopbackLossRelay | None = None
    peer_error: BaseException | None = None
    relay_error: BaseException | None = None
    server_error: BaseException | None = None
    returncode: int | None = None
    server_output = b""
    try:
        peer_port = port
        if loss:
            relay = LoopbackLossRelay(port)
            relay.start()
            peer_port = relay.address[1]
        if peer == "openssl":
            openssl_peer(
                args.openssl,
                peer_port,
                root["cert"],
                leaf["der"],
                work / "intermediate.der",
                work,
                name,
            )
        else:
            curl_peer(args.curl, peer_port, root["cert"], work, name)
    except BaseException as exc:
        peer_error = exc
    finally:
        if relay is not None:
            try:
                relay.stop()
                relay.check(mode)
            except BaseException as exc:
                relay_error = exc
        try:
            returncode, server_output = stop_server(proc)
        except BaseException as exc:
            server_error = exc

    if peer_error is not None:
        try:
            raise peer_error
        finally:
            if relay_error is not None:
                print(f"relay cleanup after peer failure: {relay_error}", file=sys.stderr)
            if server_error is not None:
                print(f"server cleanup after peer failure: {server_error}", file=sys.stderr)
    if relay_error is not None:
        raise relay_error
    if server_error is not None:
        raise server_error
    require(returncode is not None, f"native server result missing after the {peer}/{mode} peer")

    expected = ready_line + expected_server_line(mode)
    actual = ready_line + server_output
    require(returncode == 0, f"native server failed after the {peer}/{mode} peer")
    require(
        actual == expected,
        f"native server acceptance evidence differed for {peer}/{mode}: expected={expected!r} actual={actual!r}",
    )
    if relay is not None:
        print(relay.summary(mode, peer))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    parser.add_argument("--curl", required=True, type=Path, help="curl build with HTTP/3 and ML-DSA support")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe"), default="Debug")
    parser.add_argument("--zig", default="zig", help="Zig compiler executable")
    args = parser.parse_args()
    args.curl = args.curl.resolve()
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    require(args.curl.is_file() and os.access(args.curl, os.X_OK), "curl executable is unavailable")

    os.environ["OPENSSL_CONF"] = os.devnull
    old_umask = os.umask(0o077)
    try:
        openssl_version = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
        require(OPENSSL_VERSION_RE.match(openssl_version) is not None,
                "QUIC PQ peers require OpenSSL 3.5.9 or 4.1.1")
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-quic-pq-peers-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            root, intermediate, leaf = fixture_driver.prepare_and_verify(openssl, work)
            fixture = fixture_driver.write_fixture(openssl, work, root, intermediate, leaf)
            binary = build_server(args, fixture, work)

            cases = 0
            for mode in ("direct", "retry"):
                for peer in ("openssl", "curl"):
                    run_case(binary, mode, peer, args, root, leaf, work, loss=False)
                    cases += 1
                    run_case(binary, mode, peer, args, root, leaf, work, loss=True)
                    cases += 1
        print(
            f"PASS Armor QUIC PQ peers: {cases} strict verification cases "
            f"(OpenSSL {openssl_version.split()[1]}, 4 baseline + 4 loss; "
            f"OpenSSL and curl; direct and Retry)"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (mldsa.HarnessFailure, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"armor_quic_pq_peers: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
