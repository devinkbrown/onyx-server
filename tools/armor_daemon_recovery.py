#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise TLS certificate REHASH recovery on two isolated loopback daemons.

The two local daemons have independent stores, listeners, and node IDs. They do
not connect to each other and this fixture makes no claim about live mesh,
session-ticket rotation, or an external alert service.

    PYTHONDONTWRITEBYTECODE=1 python3 -B tools/armor_daemon_recovery.py \
      --server zig-out/bin/onyx-server \
      --armor zig-out/bin/armor \
      --openssl /usr/bin/openssl

All generated keys, certificates, configs, daemon logs, and account stores live
in a private temporary directory below .zig-cache and are removed on exit.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.client
import os
from pathlib import Path
import re
import select
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Any, Sequence

import armor_ech_reload as lifecycle
from armor_mldsa_client_interop import parse_openssl_version_token
import armor_pq_interop as pq


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
TLS_NAME = "localhost"
GROUP = "X25519MLKEM768"
GROUP_ID = 0x11EC
GROUP_DECIMAL = 4588
ED25519_SIGNATURE_ID = 0x0807
MLDSA65_SIGNATURE_ID = 0x0905
CERT_A_DAYS = 14
CERT_B_DAYS = 60
ALERT_THRESHOLD_DAYS = 30
IRC_TIMEOUT_S = 15.0
TLS_TIMEOUT_S = 20.0
METRICS_TIMEOUT_S = 15.0
MAX_IRC_LINE = 512
MAX_METRICS_BODY = 2 * 1024 * 1024
SERVER_NAMES = {1: "recovery-1.test", 2: "recovery-2.test"}
OP_ACCOUNT = "recoveryop"


class RecoveryFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RecoveryFailure(message)


def check_certificate_tool(version: str) -> None:
    require(len(version.splitlines()) == 1, "expected one OpenSSL version line")
    require(parse_openssl_version_token(version) in ("3.5.9", "4.1.1"),
            "recovery fixture requires OpenSSL 3.5.9 or 4.1.1")


def resolve_executable(value: str) -> str:
    path = Path(value)
    if path.is_absolute() or "/" in value:
        resolved = path.resolve(strict=True)
    else:
        found = shutil.which(value)
        require(found is not None, "could not locate the requested executable")
        resolved = Path(found).resolve(strict=True)
    require(resolved.is_file() and os.access(resolved, os.X_OK), "requested executable is not executable")
    return str(resolved)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def pem_der(path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))


def certificate_not_after(openssl: str, certificate: Path) -> int:
    value = pq.run(openssl, "x509", "-in", certificate, "-noout", "-enddate").strip()
    require(value.startswith("notAfter="), "OpenSSL omitted certificate notAfter")
    try:
        return ssl.cert_time_to_seconds(value.removeprefix("notAfter="))
    except (OverflowError, ValueError) as exc:
        raise RecoveryFailure("OpenSSL returned an invalid certificate notAfter") from exc


@dataclass(frozen=True)
class CertificateGeneration:
    label: str
    issuer_algorithm: str
    issuer_cert: Path
    issuer_key: Path
    leaf_cert: Path
    leaf_key: Path
    leaf_der: bytes
    issuer_der: bytes
    not_after_unix: int
    issuer_signature_id: int


def make_leaf(openssl: str, work: Path, label: str, issuer: tuple[Path, Path],
              issuer_algorithm: str, validity_days: int,
              issuer_signature_id: int) -> CertificateGeneration:
    certificate = work / f"{label}.pem"
    key = work / f"{label}.key.pem"
    csr = work / f"{label}.csr.pem"
    extensions = work / f"{label}.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{TLS_NAME}\n",
        encoding="ascii",
    )
    pq.run(openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
    pq.run(openssl, "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={TLS_NAME}")
    if validity_days == 0:
        # Give the negative fixture a real interval after CA creation.
        # OpenSSL 4.1.1 requires a positive value for -days.
        start = int(time.time())
        validity = ("-not_before", time.strftime("%Y%m%d%H%M%SZ", time.gmtime(start)),
                    "-not_after", time.strftime("%Y%m%d%H%M%SZ", time.gmtime(start + 2)))
    else:
        validity = ("-days", str(validity_days))
    pq.run(
        openssl,
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        issuer[0],
        "-CAkey",
        issuer[1],
        "-CAcreateserial",
        *validity,
        "-extfile",
        extensions,
        "-out",
        certificate,
    )

    details = pq.run(openssl, "x509", "-in", certificate, "-noout", "-text")
    require("Public Key Algorithm: ED25519" in details, f"{label} leaf is not Ed25519")
    signature_name = "ED25519" if issuer_algorithm == "ED25519" else "ML-DSA-65"
    require(
        details.count(f"Signature Algorithm: {signature_name}") == 2,
        f"{label} leaf was not signed by the expected issuer algorithm",
    )
    if validity_days > 0:
        checked = pq.run(
            openssl,
            "verify",
            "-CAfile",
            issuer[0],
            "-verify_hostname",
            TLS_NAME,
            "-purpose",
            "sslserver",
            certificate,
        )
        require(checked.strip().endswith(": OK"), f"OpenSSL did not verify {label}")

    for path in (certificate, key, csr, extensions):
        os.chmod(path, 0o600)
    return CertificateGeneration(
        label=label,
        issuer_algorithm=issuer_algorithm,
        issuer_cert=issuer[0],
        issuer_key=issuer[1],
        leaf_cert=certificate,
        leaf_key=key,
        leaf_der=pem_der(certificate),
        issuer_der=pem_der(issuer[0]),
        not_after_unix=certificate_not_after(openssl, certificate),
        issuer_signature_id=issuer_signature_id,
    )


def write_trust_bundle(path: Path, generations: Sequence[CertificateGeneration]) -> None:
    seen: set[bytes] = set()
    bundle = bytearray()
    for generation in generations:
        require(generation.issuer_der not in seen, "staged trust roots are not distinct")
        seen.add(generation.issuer_der)
        bundle.extend(generation.issuer_cert.read_bytes())
    path.write_bytes(bundle)
    os.chmod(path, 0o600)


def render_config(node_id: int, irc_port: int, tls_port: int, metrics_port: int,
                  server_name: str, account_db: Path, certificate: Path, key: Path,
                  node_secret: str, cloak_secret: str, request_mldsa: bool = False) -> str:
    require(node_id in SERVER_NAMES and server_name == SERVER_NAMES[node_id], "invalid fixture node identity")
    require(len({irc_port, tls_port, metrics_port}) == 3, "node listener ports are not distinct")
    return "\n".join((
        "[node]",
        f"id = {node_id}",
        f'secret_key = "{node_secret}"',
        "[network]",
        f'server_name = "{server_name}"',
        "[cloak]",
        f'secret = "{cloak_secret}"',
        "[limits]",
        "num_shards = 1",
        "[listen]",
        f'host = "{HOST}"',
        f"irc = {irc_port}",
        "[sasl]",
        "enabled = true",
        f'account_db = "{account_db.as_posix()}"',
        "[accounts]",
        "pbkdf2_rounds = 10000",
        "[[oper_groups]]",
        'name = "recovery"',
        'privileges = ["server_rehash"]',
        "[[opers]]",
        f'account = "{OP_ACCOUNT}"',
        'class = "recovery"',
        "[tls]",
        "enabled = true",
        f"port = {tls_port}",
        f'cert_path = "{certificate.as_posix()}"',
        f'key_path = "{key.as_posix()}"',
        f'dns_name = "{TLS_NAME}"',
        "enable_tls12 = false",
        *(("request_client_cert = true", "allow_mldsa_client_cert = true") if request_mldsa else ()),
        "require_hybrid_kex = true",
        f'groups = ["{GROUP}"]',
        'alpn = ["irc"]',
        "enable_resumption = false",
        "[metrics]",
        f'bind = "{HOST}"',
        f"listen = {metrics_port}",
        "[stats]",
        'interval = "1s"',
        "",
    ))


def atomic_write(path: Path, data: str) -> None:
    temporary = path.with_name(path.name + ".new")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def check_config(binary: Path, config: Path, cwd: Path) -> None:
    result = subprocess.run(
        (str(binary), "--check-config", str(config)),
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        text=True,
    )
    require(result.returncode == 0, "Onyx Server rejected the initial recovery config")


def stop_process_group(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
    require(process.poll() is not None, "fixture child did not exit during bounded cleanup")


@dataclass
class RecoveryNode:
    node_id: int
    server_name: str
    root: Path
    config: Path
    account_db: Path
    irc_port: int
    tls_port: int
    metrics_port: int
    process: subprocess.Popen[bytes]
    log_path: Path
    listener_inodes: dict[int, int]
    node_secret: str
    cloak_secret: str
    active_generation: str = "A"
    held_clients: list["ArmorControlClient"] | None = None

    @property
    def ports(self) -> tuple[int, int, int]:
        return self.irc_port, self.tls_port, self.metrics_port


def wait_daemon_ready(node_process: subprocess.Popen[bytes], log_path: Path,
                      port: int, timeout: float = 30.0) -> None:
    marker = f"onyx-server: listening on {HOST}:{port} ".encode("ascii")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if node_process.poll() is not None:
            raise RecoveryFailure(f"recovery daemon exited during startup ({node_process.returncode})")
        try:
            if marker in log_path.read_bytes():
                return
        except FileNotFoundError:
            pass
        time.sleep(0.025)
    raise TimeoutError("recovery daemon did not emit its listening banner")


def start_node(stack: contextlib.ExitStack, binary: Path, root: Path, node_id: int,
               ports: tuple[int, int, int], cert_a: CertificateGeneration,
               request_mldsa: bool = False) -> RecoveryNode:
    node_root = root / f"node-{node_id}"
    private = node_root / "private"
    private.mkdir(parents=True, mode=0o700)
    config = node_root / "server.toml"
    account_db = private / "accounts.wal"
    server_name = SERVER_NAMES[node_id]
    node_secret = secrets.token_hex(32)
    cloak_secret = secrets.token_urlsafe(32)
    initial = render_config(
        node_id,
        ports[0],
        ports[1],
        ports[2],
        server_name,
        account_db,
        cert_a.leaf_cert,
        cert_a.leaf_key,
        node_secret,
        cloak_secret,
        request_mldsa=request_mldsa,
    )
    atomic_write(config, initial)
    check_config(binary, config, node_root)

    log_path = node_root / "daemon.log"
    log_file = log_path.open("wb")
    stack.callback(log_file.close)
    process = subprocess.Popen(
        (str(binary), str(config)),
        cwd=node_root,
        stdin=subprocess.DEVNULL,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    stack.callback(stop_process_group, process)
    listeners = lifecycle.wait_listener_endpoint_inodes(process, ports, timeout=25.0)
    wait_daemon_ready(process, log_path, ports[0])
    return RecoveryNode(
        node_id=node_id,
        server_name=server_name,
        root=node_root,
        config=config,
        account_db=account_db,
        irc_port=ports[0],
        tls_port=ports[1],
        metrics_port=ports[2],
        process=process,
        log_path=log_path,
        listener_inodes=listeners,
        node_secret=node_secret,
        cloak_secret=cloak_secret,
        held_clients=[],
    )


class ArmorControlClient:
    """Interactive Armor client for an IRC socket held across REHASH."""

    def __init__(self, armor: Path, node: RecoveryNode, trust_bundle: Path,
                 label: str):
        self.label = label
        args = (
            str(armor),
            "s_client",
            "-connect",
            f"{HOST}:{node.tls_port}",
            "-servername",
            TLS_NAME,
            "-CAfile",
            str(trust_bundle),
            "-groups",
            GROUP,
            "-alpn",
            "irc",
        )
        self.process = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
        )
        self.buffer = bytearray()
        self.lines: list[bytes] = []

    def send(self, line: bytes) -> None:
        require(self.process.stdin is not None, f"{self.label} client stdin is closed")
        require(self.process.poll() is None, f"{self.label} Armor client exited")
        self.process.stdin.write(line + b"\r\n")
        self.process.stdin.flush()

    def _read_available(self, timeout: float) -> None:
        require(self.process.stdout is not None, f"{self.label} client stdout is closed")
        ready, _, _ = select.select([self.process.stdout.fileno()], [], [], max(0.0, timeout))
        if not ready:
            return
        data = os.read(self.process.stdout.fileno(), 65536)
        if not data:
            raise RecoveryFailure(f"{self.label} Armor client closed its output")
        self.buffer.extend(data)
        require(len(self.buffer) <= 65536, f"{self.label} Armor output line exceeded its bound")
        while b"\n" in self.buffer:
            raw, _, rest = self.buffer.partition(b"\n")
            self.buffer = bytearray(rest)
            line = raw.rstrip(b"\r")
            require(len(line) <= 4096, f"{self.label} Armor output line exceeded its bound")
            self.lines.append(line)
            if line.startswith(b"PING "):
                self.send(b"PONG " + line[5:])

    def wait_for(self, marker: bytes, start: int = 0, timeout: float = 20.0) -> bytes:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for line in self.lines[start:]:
                if marker in line:
                    return line
            if self.process.poll() is not None:
                raise RecoveryFailure(f"{self.label} Armor client exited before expected IRC evidence")
            self._read_available(min(0.1, deadline - time.monotonic()))
        raise TimeoutError(f"{self.label} Armor client did not receive required IRC evidence")

    def require_session(self) -> None:
        self.wait_for(b"Verify return code: 0 (ok)", timeout=TLS_TIMEOUT_S)
        joined = b"\n".join(self.lines)
        required = (
            f"Group     : {GROUP} (0x{GROUP_ID:04x})".encode("ascii"),
            b"ALPN      : irc",
            b"Verify return code: 0 (ok)",
        )
        require(all(item in joined for item in required), f"{self.label} did not establish strict hybrid IRC TLS")

    def register(self, nick: bytes, username: bytes) -> None:
        start = len(self.lines)
        self.send(b"NICK " + nick)
        self.send(b"USER " + username + b" 0 * :Onyx daemon recovery fixture")
        self.wait_for(b" 001 ", start=start, timeout=IRC_TIMEOUT_S)

    def command(self, line: bytes, marker: bytes, timeout: float = IRC_TIMEOUT_S) -> bytes:
        start = len(self.lines)
        self.send(line)
        return self.wait_for(marker, start=start, timeout=timeout)

    def ping(self, node: RecoveryNode, nonce: bytes) -> None:
        response = self.command(b"PING :" + nonce, nonce, timeout=IRC_TIMEOUT_S)
        expected = (
            b":" + node.server_name.encode("ascii") + b" PONG "
            + node.server_name.encode("ascii") + b" :" + nonce
        )
        require(response == expected, f"{self.label} held socket returned a non-exact PONG")

    def close(self) -> None:
        if self.process.poll() is None:
            try:
                self.send(b"QUIT :recovery fixture cleanup")
            except (BrokenPipeError, OSError, RecoveryFailure):
                pass
        stop_process_group(self.process)
        for stream in (self.process.stdin, self.process.stdout):
            if stream is not None and not stream.closed:
                stream.close()


def authenticate_operator(owner: ArmorControlClient, operator: ArmorControlClient,
                          password: str, node_id: int) -> None:
    owner_nick = f"rcowner{node_id}".encode("ascii")
    operator_nick = f"rcoper{node_id}".encode("ascii")
    owner.register(owner_nick, b"rc-owner")
    owner.command(f"REGISTER {OP_ACCOUNT} * {password}".encode("ascii"), b"REGISTER SUCCESS", timeout=30)
    operator.command(b"CAP LS 302", b" LS ")
    operator.command(b"CAP REQ :sasl", b" ACK ")
    operator.command(b"AUTHENTICATE PLAIN", b"AUTHENTICATE +")
    payload = base64.b64encode(
        b"\0" + OP_ACCOUNT.encode("ascii") + b"\0" + password.encode("ascii")
    )
    operator.command(b"AUTHENTICATE " + payload, b" 903 ", timeout=30)
    start = len(operator.lines)
    operator.send(b"CAP END")
    operator.send(b"NICK " + operator_nick)
    operator.send(b"USER rc-operator 0 * :Onyx recovery operator")
    operator.wait_for(b" 381 ", start=start, timeout=IRC_TIMEOUT_S)


def check_rehash_response(lines: Sequence[bytes], expected_note: str,
                          error_name: str | None) -> None:
    failure_lines = [line for line in lines if b"REHASH: TLS cert reload failed" in line]
    reply_lines = [line for line in lines if b" 382 " in line]
    if error_name is None:
        require(not failure_lines, "successful REHASH also emitted a TLS reload failure NOTICE")
        required = b"TLS certificates reloaded"
    else:
        expected_notice = (
            f"REHASH: TLS cert reload failed ({error_name}); keeping current certificates".encode("ascii")
        )
        require(len(failure_lines) == 1 and failure_lines[0].endswith(expected_notice),
                f"REHASH did not emit the expected {error_name} TLS failure NOTICE")
        required = b"TLS certificates unchanged"
    numeric_note = re.compile(
        rb"[0-9]+ oper bindings; " + re.escape(required) + rb"\)"
    )
    suffix_marker = b":Configuration reloaded ("
    note_tail = reply_lines[0].rsplit(suffix_marker, 1) if len(reply_lines) == 1 else []
    require(
        len(reply_lines) == 1
        and len(note_tail) == 2
        and numeric_note.fullmatch(note_tail[1]) is not None,
        f"REHASH did not return the exact 382 note for {expected_note}",
    )


def rehash(node: RecoveryNode, operator: ArmorControlClient,
           config_text: str, expected_status: str,
           error_name: str | None = None) -> None:
    atomic_write(node.config, config_text)
    start = len(operator.lines)
    operator.send(b"REHASH")
    if error_name is not None:
        operator.wait_for(
            f"REHASH: TLS cert reload failed ({error_name}); keeping current certificates".encode("ascii"),
            start=start,
            timeout=30,
        )
    operator.wait_for(b" 382 ", start=start, timeout=30)
    check_rehash_response(operator.lines[start:], expected_status, error_name)
    require(node.process.poll() is None, f"node {node.node_id} exited during REHASH")


def assert_held_clients(nodes: Sequence[RecoveryNode], event_id: int) -> int:
    ping_count = 0
    for node in nodes:
        require(node.process.poll() is None, f"node {node.node_id} exited during held-client check")
        require(node.held_clients is not None and len(node.held_clients) == 2,
                f"node {node.node_id} lost an IRC control client")
        for client in node.held_clients:
            nonce = f"held-{event_id}-node{node.node_id}-{client.label}".encode("ascii")
            client.ping(node, nonce)
            ping_count += 1
        observed = lifecycle.listener_endpoint_inodes(node.process.pid, node.ports)
        require(observed == node.listener_inodes, f"node {node.node_id} listener endpoint inodes changed")
    return ping_count


def read_u16(data: bytes, position: int, label: str) -> tuple[int, int]:
    require(position + 2 <= len(data), f"truncated TLS {label}")
    return int.from_bytes(data[position:position + 2], "big"), position + 2


def vector8(data: bytes, position: int, label: str) -> tuple[bytes, int]:
    require(position < len(data), f"truncated TLS {label} vector")
    size = data[position]
    position += 1
    require(position + size <= len(data), f"truncated TLS {label} body")
    return data[position:position + size], position + size


def vector16(data: bytes, position: int, label: str) -> tuple[bytes, int]:
    size, position = read_u16(data, position, f"{label} vector length")
    require(position + size <= len(data), f"truncated TLS {label} body")
    return data[position:position + size], position + size


def parse_server_hello(data: bytes) -> dict[str, Any]:
    require(len(data) >= 4 and data[0] == 2, "TLS callback did not contain ServerHello")
    require(int.from_bytes(data[1:4], "big") == len(data) - 4, "TLS ServerHello length mismatch")
    body = data[4:]
    require(len(body) >= 38, "truncated TLS ServerHello fixed fields")
    hrr_random = bytes.fromhex(
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
    )
    if body[2:34] == hrr_random:
        return {"hello_retry_request": True}
    position = 34
    _, position = vector8(body, position, "ServerHello session id")
    require(position + 3 <= len(body), "truncated TLS ServerHello cipher fields")
    position += 3
    extensions, position = vector16(body, position, "ServerHello extensions")
    require(position == len(body), "trailing TLS ServerHello bytes")
    cursor = 0
    values: dict[int, bytes] = {}
    while cursor < len(extensions):
        extension_id, cursor = read_u16(extensions, cursor, "ServerHello extension id")
        content, cursor = vector16(extensions, cursor, "ServerHello extension")
        require(extension_id not in values, "duplicate TLS ServerHello extension")
        values[extension_id] = content
    require(values.get(43) == b"\x03\x04", "server did not select TLS 1.3")
    key_share = values.get(51)
    require(key_share is not None and len(key_share) >= 5, "ServerHello omitted a full key_share")
    group_id = int.from_bytes(key_share[:2], "big")
    share_length = int.from_bytes(key_share[2:4], "big")
    require(share_length == len(key_share) - 4 and share_length > 0,
            "ServerHello key_share declared length mismatch")
    return {"hello_retry_request": False, "group_id": group_id, "share_length": share_length}


class TlsTrace:
    def __init__(self):
        self.server_hellos: list[dict[str, Any]] = []
        self.hrr_count = 0
        self.errors: list[str] = []

    def callback(self, _connection: Any, direction: str, _version: Any,
                 content_type: Any, message_type: Any, data: bytes) -> None:
        try:
            if direction != "read" or int(content_type) != 22 or int(message_type) != 2:
                return
            hello = parse_server_hello(bytes(data))
            if hello["hello_retry_request"]:
                self.hrr_count += 1
            else:
                self.server_hellos.append(hello)
        except BaseException as exc:
            self.errors.append(type(exc).__name__)


def make_client_context(trust_bundle: Path, trace: TlsTrace) -> ssl.SSLContext:
    require(hasattr(ssl.SSLContext, "_msg_callback"), "CPython TLS message callback is required")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_verify_locations(cafile=str(trust_bundle))
    context.set_alpn_protocols(["irc"])
    context._msg_callback = trace.callback
    return context


class IrcReader:
    def __init__(self, client: ssl.SSLSocket):
        self.client = client
        self.buffer = bytearray()

    def line(self, deadline: float) -> bytes:
        while True:
            split = self.buffer.find(b"\r\n")
            if split >= 0:
                require(split <= MAX_IRC_LINE - 2, "IRC response exceeded the wire line limit")
                value = bytes(self.buffer[:split])
                del self.buffer[:split + 2]
                return value
            require(len(self.buffer) <= MAX_IRC_LINE, "IRC receive buffer exceeded its bound")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "IRC response deadline expired")
            self.client.settimeout(min(0.5, remaining))
            try:
                data = self.client.recv(4096)
            except socket.timeout:
                continue
            require(bool(data), "TLS IRC connection closed before expected response")
            self.buffer.extend(data)


def read_until_irc(client: ssl.SSLSocket, reader: IrcReader,
                   predicate, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    while True:
        line = reader.line(deadline)
        if line.startswith(b"PING "):
            client.sendall(b"PONG " + line[5:] + b"\r\n")
            continue
        if predicate(line):
            return line


def fresh_tls_probe(node: RecoveryNode, trust_bundle: Path,
                    generation: CertificateGeneration, event_id: int,
                    probe_id: int) -> dict[str, Any]:
    trace = TlsTrace()
    context = make_client_context(trust_bundle, trace)
    nickname = f"r{event_id}n{node.node_id}p{probe_id}".encode("ascii")
    nonce = f"r{event_id}-n{node.node_id}-p{probe_id}".encode("ascii")
    with socket.create_connection((HOST, node.tls_port), timeout=TLS_TIMEOUT_S) as raw:
        with context.wrap_socket(raw, server_hostname=TLS_NAME) as client:
            require(client.version() == "TLSv1.3", "fresh reconnect did not use TLS 1.3")
            require(client.selected_alpn_protocol() == "irc", "fresh reconnect did not negotiate ALPN irc")
            require(client.session_reused is False, "fresh reconnect unexpectedly resumed a TLS session")
            require(client.getpeercert(binary_form=True) == generation.leaf_der,
                    "fresh reconnect verified the wrong serving leaf DER")
            presented = tuple(bytes(cert) for cert in client.get_unverified_chain())
            verified = tuple(bytes(cert) for cert in client.get_verified_chain())
            require(presented == (generation.leaf_der,), "fresh reconnect presented an unexpected DER chain")
            require(verified == (generation.leaf_der, generation.issuer_der),
                    "fresh reconnect verified an unexpected DER chain")
            require(len(trace.server_hellos) == 1 and trace.hrr_count == 0,
                    "fresh reconnect did not complete one direct ServerHello")
            require(trace.server_hellos[0]["group_id"] == GROUP_ID,
                    "fresh reconnect did not negotiate X25519MLKEM768 (group 4588)")
            require(not trace.errors, "CPython TLS message callback failed")

            reader = IrcReader(client)
            client.sendall(b"NICK " + nickname + b"\r\nUSER recovery 0 * :Fresh TLS reconnect\r\n")
            welcome = read_until_irc(
                client,
                reader,
                lambda line: line.startswith(
                    b":" + node.server_name.encode("ascii") + b" 001 " + nickname + b" :"
                ),
                IRC_TIMEOUT_S,
            )
            require(welcome.startswith(b":" + node.server_name.encode("ascii") + b" 001 " + nickname + b" :"),
                    "fresh reconnect did not receive the exact server 001 nickname")
            expected_pong = (
                b":" + node.server_name.encode("ascii") + b" PONG "
                + node.server_name.encode("ascii") + b" :" + nonce
            )
            client.sendall(b"PING :" + nonce + b"\r\n")
            pong = read_until_irc(client, reader, lambda line: line == expected_pong, IRC_TIMEOUT_S)
            require(pong == expected_pong, "fresh reconnect PONG did not exactly match its nonce")

            second_nonce = nonce + b"-held"
            expected_second_pong = (
                b":" + node.server_name.encode("ascii") + b" PONG "
                + node.server_name.encode("ascii") + b" :" + second_nonce
            )
            client.sendall(b"PING :" + second_nonce + b"\r\n")
            second_pong = read_until_irc(
                client, reader, lambda line: line == expected_second_pong, IRC_TIMEOUT_S,
            )
            require(second_pong == expected_second_pong, "fresh reconnect held-client PING/PONG failed")
            return {
                "node_id": node.node_id,
                "probe_id": probe_id,
                "generation": generation.label,
                "tls_version": client.version(),
                "alpn": client.selected_alpn_protocol(),
                "session_reused": client.session_reused,
                "group_id": trace.server_hellos[0]["group_id"],
                "presented_certificate_count": len(presented),
                "verified_certificate_count": len(verified),
                "irc_001": True,
                "exact_nonce_pong": True,
                "held_client_ping_pong": True,
            }


def parse_expiry_metric(body: str) -> int:
    prefix = 'onyx_tls_certificate_expiry_days{source="default",server_name=""} '
    matches = [line[len(prefix):] for line in body.splitlines() if line.startswith(prefix)]
    require(len(matches) == 1, "Prometheus scrape omitted or duplicated the default certificate expiry series")
    try:
        return int(matches[0])
    except ValueError as exc:
        raise RecoveryFailure("default certificate expiry metric was not an integer") from exc


def scrape_expiry_metric(port: int) -> int:
    connection = http.client.HTTPConnection(HOST, port, timeout=METRICS_TIMEOUT_S)
    try:
        connection.request("GET", "/metrics", headers={"Host": "localhost", "Connection": "close"})
        response = connection.getresponse()
        require(response.status == 200, "loopback metrics listener returned a non-200 status")
        body = response.read(MAX_METRICS_BODY + 1)
        require(len(body) <= MAX_METRICS_BODY, "metrics exposition exceeded its body limit")
        return parse_expiry_metric(body.decode("utf-8", "strict"))
    finally:
        connection.close()


def expected_metric_days(not_after_unix: int, now_unix: int | None = None) -> int:
    if now_unix is None:
        now_unix = int(time.time())
    return (not_after_unix - now_unix) // 86_400


def metric_matches_deadline(value: int, not_after_unix: int, now_unix: int | None = None) -> bool:
    expected = expected_metric_days(not_after_unix, now_unix)
    return abs(value - expected) <= 1


def wait_expiry_metric(node: RecoveryNode, generation: CertificateGeneration,
                       timeout: float = 12.0) -> int:
    deadline = time.monotonic() + timeout
    last_error: BaseException | None = None
    while time.monotonic() < deadline:
        if node.process.poll() is not None:
            raise RecoveryFailure(f"node {node.node_id} exited before metric verification")
        try:
            value = scrape_expiry_metric(node.metrics_port)
            if metric_matches_deadline(value, generation.not_after_unix):
                below_threshold = value < ALERT_THRESHOLD_DAYS
                require(
                    below_threshold == (generation.label == "A"),
                    "certificate expiry gauge crossed the wrong 30-day alert threshold",
                )
                return value
        except (OSError, UnicodeError, RecoveryFailure) as exc:
            last_error = exc
        time.sleep(0.2)
    detail = "" if last_error is None else f" ({type(last_error).__name__})"
    raise TimeoutError(f"node {node.node_id} metrics did not match the active leaf notAfter{detail}")


def apply_candidate_config(node: RecoveryNode, candidate: CertificateGeneration,
                           key_path: Path | None = None) -> str:
    if key_path is None:
        key_path = candidate.leaf_key
    return render_config(
        node.node_id,
        node.irc_port,
        node.tls_port,
        node.metrics_port,
        node.server_name,
        node.account_db,
        candidate.leaf_cert,
        key_path,
        node.node_secret,
        node.cloak_secret,
    )


def prove_recovery_event(nodes: Sequence[RecoveryNode], generations: dict[str, CertificateGeneration],
                         trust_bundle: Path, event_id: int, stage: str) -> dict[str, Any]:
    held_pings = assert_held_clients(nodes, event_id)
    metrics: dict[int, int] = {}
    probes: list[dict[str, Any]] = []
    for node in nodes:
        active = generations[node.active_generation]
        metrics[node.node_id] = wait_expiry_metric(node, active)
        for probe_id in (1, 2):
            probes.append(fresh_tls_probe(node, trust_bundle, active, event_id, probe_id))
    return {
        "event_id": event_id,
        "stage": stage,
        "active_generations": {str(node.node_id): node.active_generation for node in nodes},
        "expiry_days_by_node": {str(node_id): value for node_id, value in metrics.items()},
        "held_client_pings": held_pings,
        "fresh_reconnects": probes,
    }


def do_rehash_event(node: RecoveryNode, operator: ArmorControlClient,
                    candidate: CertificateGeneration, key_path: Path,
                    expected_error: str | None, generations: dict[str, CertificateGeneration],
                    nodes: Sequence[RecoveryNode], trust_bundle: Path,
                    event_id: int, stage: str) -> dict[str, Any]:
    original_key: Path | None = None
    moved_key: Path | None = None
    if expected_error == "FileNotFound":
        require(key_path == candidate.leaf_key and key_path.is_file(), "missing-key stage key is not present")
        moved_key = key_path.with_suffix(key_path.suffix + ".away")
        require(not moved_key.exists(), "missing-key staging path already exists")
        os.replace(key_path, moved_key)
        original_key = key_path
    try:
        rehash(node, operator, apply_candidate_config(node, candidate, key_path), stage, expected_error)
    finally:
        if original_key is not None and moved_key is not None:
            os.replace(moved_key, original_key)

    if expected_error is None:
        node.active_generation = candidate.label
    evidence = prove_recovery_event(nodes, generations, trust_bundle, event_id, stage)
    print(
        f"PASS recovery stage={stage} target_node={node.node_id} "
        f"active={node.active_generation} fresh_reconnects={len(evidence['fresh_reconnects'])} "
        f"held_pings={evidence['held_client_pings']} "
        "expiry_days_by_node="
        + ",".join(
            f"{node_id}:{days}"
            for node_id, days in sorted(evidence["expiry_days_by_node"].items())
        )
        + f" metric_leaf_tolerance_days=1 alert_threshold_days={ALERT_THRESHOLD_DAYS}",
        flush=True,
    )
    return evidence


def wait_for_expiry(not_after: int) -> None:
    deadline = time.monotonic() + 5
    while int(time.time()) <= not_after:
        require(time.monotonic() < deadline, "short-lived replacement did not expire on time")
        time.sleep(0.05)


def run_fixture(binary: Path, armor: Path, openssl: str, scratch: Path) -> None:
    require(sys.platform.startswith("linux") and Path("/proc/self/status").is_file(),
            "Linux /proc is required for local listener evidence")
    require(hasattr(ssl.SSLSocket, "get_unverified_chain")
            and hasattr(ssl.SSLSocket, "get_verified_chain"),
            "CPython presented and verified TLS chain accessors are required")
    with tempfile.TemporaryDirectory(prefix="armor-daemon-recovery-", dir=scratch) as temporary:
        root = Path(temporary)
        issuer_a = pq.authority(openssl, root, "ED25519")
        issuer_b = pq.authority(openssl, root, "ML-DSA-65")
        cert_a = make_leaf(openssl, root, "A", issuer_a,
                           "ED25519", CERT_A_DAYS, ED25519_SIGNATURE_ID)
        cert_b = make_leaf(openssl, root, "B", issuer_b,
                           "ML-DSA-65", CERT_B_DAYS, MLDSA65_SIGNATURE_ID)
        cert_expired = make_leaf(openssl, root, "B-expired", issuer_b,
                                 "ML-DSA-65", 0, MLDSA65_SIGNATURE_ID)
        generations = {"A": cert_a, "B": cert_b}
        require(cert_a.not_after_unix < cert_b.not_after_unix,
                "A and B certificate notAfter values are not distinct and ordered")
        require(cert_a.not_after_unix - int(time.time()) < ALERT_THRESHOLD_DAYS * 86_400,
                "A certificate does not cross below the configured alert threshold")
        require(cert_b.not_after_unix - int(time.time()) >= ALERT_THRESHOLD_DAYS * 86_400,
                "B certificate does not cross above the configured alert threshold")
        print(
            "certificate_deadlines "
            f"A_not_after_unix={cert_a.not_after_unix} "
            f"A_expiry_days={expected_metric_days(cert_a.not_after_unix)} "
            f"B_not_after_unix={cert_b.not_after_unix} "
            f"B_expiry_days={expected_metric_days(cert_b.not_after_unix)} "
            f"alert_threshold_days={ALERT_THRESHOLD_DAYS}",
            flush=True,
        )
        wait_for_expiry(cert_expired.not_after_unix)
        trust_bundle = root / "staged-ca-trust.pem"
        write_trust_bundle(trust_bundle, (cert_a, cert_b))

        port_reservations = lifecycle.reserve_loopback_ports(6)
        ports = (port_reservations[0:3], port_reservations[3:6])
        with contextlib.ExitStack() as cleanup:
            nodes = [
                start_node(cleanup, binary, root, node_id, ports[node_id - 1], cert_a)
                for node_id in (1, 2)
            ]
            passwords = {node.node_id: secrets.token_urlsafe(24) for node in nodes}
            for node in nodes:
                owner = ArmorControlClient(armor, node, trust_bundle, f"owner-{node.node_id}")
                cleanup.callback(owner.close)
                operator = ArmorControlClient(armor, node, trust_bundle, f"operator-{node.node_id}")
                cleanup.callback(operator.close)
                owner.require_session()
                operator.require_session()
                authenticate_operator(owner, operator, passwords[node.node_id], node.node_id)
                node.held_clients = [owner, operator]

            for node in nodes:
                metric = wait_expiry_metric(node, cert_a)
                require(metric < ALERT_THRESHOLD_DAYS, "initial A expiry gauge did not cross the alert threshold")

            events: list[dict[str, Any]] = []
            event_id = 0
            stages = (
                ("missing-key", cert_b, "FileNotFound"),
                ("expired-candidate", cert_expired, "Expired"),
                ("apply-B", cert_b, None),
                ("rollback-A", cert_a, None),
                ("reapply-B", cert_b, None),
            )
            for stage, candidate, expected_error in stages:
                for node in nodes:
                    event_id += 1
                    events.append(
                        do_rehash_event(
                            node,
                            node.held_clients[1],
                            candidate,
                            candidate.leaf_key,
                            expected_error,
                            generations,
                            nodes,
                            trust_bundle,
                            event_id,
                            stage,
                        )
                    )
            require(len(events) == 10, "recovery sequence did not complete every serialized node event")
            require(all(node.active_generation == "B" for node in nodes),
                    "both independent daemons did not finish on certificate generation B")
            print(
                "PASS recovery complete independent_nodes=2 events=10 fresh_reconnects=40 "
                f"held_clients={sum(len(node.held_clients or []) for node in nodes)} "
                f"alert_threshold_days={ALERT_THRESHOLD_DAYS}; live_mesh=false ticket_rotation=false external_alert=false",
                flush=True,
            )


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--server",
        type=Path,
        default=ROOT / "zig-out/bin/onyx-server",
    )
    parser.add_argument(
        "--armor",
        type=Path,
        default=ROOT / "zig-out/bin/armor",
    )
    parser.add_argument("--openssl", default="/usr/bin/openssl")
    parser.add_argument("--scratch-dir", type=Path, default=ROOT / ".zig-cache")
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()
    binary = args.server.resolve(strict=True)
    armor = args.armor.resolve(strict=True)
    openssl = resolve_executable(args.openssl)
    scratch = args.scratch_dir.resolve(strict=True)
    require(scratch.is_dir(), "--scratch-dir must be an existing directory")
    openssl_version = pq.run(openssl, "version").strip()
    check_certificate_tool(openssl_version)
    print(openssl_version, flush=True)
    server_hash = sha256(binary)
    armor_hash = sha256(armor)
    openssl_hash = sha256(Path(openssl))
    previous_umask = os.umask(0o077)
    try:
        run_fixture(binary, armor, openssl, scratch)
    finally:
        os.umask(previous_umask)
    require(sha256(binary) == server_hash, "daemon binary changed during recovery fixture")
    require(sha256(armor) == armor_hash, "Armor binary changed during recovery fixture")
    require(sha256(Path(openssl)) == openssl_hash, "OpenSSL executable changed during recovery fixture")
    return 0


def _interrupt_handler(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    previous_sigterm = signal.signal(signal.SIGTERM, _interrupt_handler)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        sys.exit("FAIL Armor daemon recovery: interrupted")
    except (RecoveryFailure, OSError, RuntimeError, ValueError, ssl.SSLError,
            subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor daemon recovery: {type(exc).__name__}: {str(exc)[:240]}")
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
