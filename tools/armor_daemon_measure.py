#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure verified TLS and IRC completion plus live daemon RSS on loopback.

Run with the local daemon and OpenSSL executables:

    PYTHONDONTWRITEBYTECODE=1 python3 -B tools/armor_daemon_measure.py \
      --binary zig-out/bin/onyx-server \
      --openssl /usr/bin/openssl

    PYTHONDONTWRITEBYTECODE=1 python3 -B tools/armor_daemon_measure.py \
      --binary zig-out/bin/onyx-server \
      --openssl /usr/bin/openssl \
      --chain long-mldsa65

The report is one compact JSON object on stdout. Each warm-up and each measured
cohort starts a fresh disposable daemon. All daemon and client sockets target
127.0.0.1; credentials and logs live below the private scratch directory and
are removed when the tool exits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Sequence

import armor_ech_reload as ech
import armor_handshake_memory_pq as memory_pq
import armor_pq_interop as pq


ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
SERVER_NAME = "measure.local.test"
TLS_NAME = "localhost"
ALPN = "irc"
CLIENT_GROUPS = {0x001D, 0x11EC}
GROUPS = (
    {"name": "x25519", "config_name": "x25519", "id": 0x001D},
    {"name": "x25519mlkem768", "config_name": "X25519MLKEM768", "id": 0x11EC},
)
CLIENT_COUNTS = (1, 4, 8)
ROUNDS = 3
CONNECT_TIMEOUT_S = 8.0
HANDSHAKE_TIMEOUT_S = 20.0
IRC_TIMEOUT_S = 20.0
GATE_TIMEOUT_S = 30.0
BATCH_TIMEOUT_S = 45.0
MAX_IRC_BUFFER = 1 << 20
CHAIN_SHORT = "short"
CHAIN_LONG_MLDSA65 = "long-mldsa65"
CHAIN_CHOICES = (CHAIN_SHORT, CHAIN_LONG_MLDSA65)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def pem_der(path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))


def der_manifest_entry(label: str, der: bytes) -> dict[str, Any]:
    return {
        "label": label,
        "sha256": hashlib.sha256(der).hexdigest(),
        "der_size_bytes": len(der),
    }


def build_chain_manifest(
    chain_label: str,
    presented: Sequence[tuple[str, bytes]],
    trust_anchor: tuple[str, bytes],
) -> dict[str, Any]:
    presented_entries = [der_manifest_entry(label, der) for label, der in presented]
    trust_entry = der_manifest_entry(*trust_anchor)
    verified_entries = [*presented_entries, trust_entry]
    return {
        "chain": chain_label,
        "presented_certificate_count": len(presented_entries),
        "verified_certificate_count": len(verified_entries),
        "presented_der_bytes": sum(entry["der_size_bytes"] for entry in presented_entries),
        "verified_der_bytes": sum(entry["der_size_bytes"] for entry in verified_entries),
        "presented": presented_entries,
        "verified": verified_entries,
        "trust_anchor": trust_entry,
    }


def openssl_verify_args(openssl: str, root_cert: Path, intermediates: Path,
                        leaf_cert: Path) -> tuple[str, ...]:
    return (
        openssl,
        "verify",
        "-trusted",
        str(root_cert),
        "-untrusted",
        str(intermediates),
        "-verify_hostname",
        TLS_NAME,
        "-purpose",
        "sslserver",
        str(leaf_cert),
    )


def preflight_long_chain(openssl: str, work: Path, root_cert: Path, leaf_cert: Path,
                         intermediate_files: Sequence[Path]) -> dict[str, Any]:
    intermediates = work / "long-mldsa65-intermediates.pem"
    intermediates.write_bytes(b"".join(path.read_bytes() for path in intermediate_files))
    missing_leaf_issuer = work / "long-mldsa65-intermediates-missing-leaf-issuer.pem"
    missing_leaf_issuer.write_bytes(b"".join(path.read_bytes() for path in intermediate_files[1:]))
    missing_root_child = work / "long-mldsa65-intermediates-missing-root-child.pem"
    missing_root_child.write_bytes(b"".join(path.read_bytes() for path in intermediate_files[:-1]))

    complete = subprocess.run(
        openssl_verify_args(openssl, root_cert, intermediates, leaf_cert),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        text=True,
    )
    require(
        complete.returncode == 0 and not complete.stderr
        and complete.stdout.strip().endswith(": OK"),
        "OpenSSL did not verify the complete long ML-DSA issuer chain",
    )

    missing_leaf = subprocess.run(
        openssl_verify_args(openssl, root_cert, missing_leaf_issuer, leaf_cert),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        text=True,
    )
    leaf_refusal = (missing_leaf.stdout + missing_leaf.stderr).lower()
    require(
        missing_leaf.returncode != 0
        and "error 20 at 0 depth lookup: unable to get local issuer certificate" in leaf_refusal
        and "usage:" not in leaf_refusal,
        "OpenSSL did not refuse the long chain with its leaf issuer missing at depth 0",
    )

    missing_root = subprocess.run(
        openssl_verify_args(openssl, root_cert, missing_root_child, leaf_cert),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
        text=True,
    )
    root_refusal = (missing_root.stdout + missing_root.stderr).lower()
    require(
        missing_root.returncode != 0
        and "error 20 at 3 depth lookup: unable to get local issuer certificate" in root_refusal
        and "usage:" not in root_refusal,
        "OpenSSL did not refuse the long chain with its root-child intermediate missing at depth 3",
    )
    return {
        "complete_chain": "verified",
        "missing_leaf_issuer": "refused",
        "missing_leaf_issuer_depth": 0,
        "missing_root_child_intermediate": "refused",
        "missing_root_child_depth": 3,
    }


def prepare_identity(openssl: str, work: Path, chain_label: str) -> tuple[
    tuple[Path, Path], Path, tuple[bytes, ...], tuple[bytes, ...], dict[str, Any],
]:
    if chain_label == CHAIN_SHORT:
        root_cert, root_key = pq.authority(openssl, work, "ED25519")
        leaf_cert, leaf_key = pq.leaf(openssl, work, "ED25519", (root_cert, root_key))
        presented_specs = [("leaf", leaf_cert)]
        identity_cert = leaf_cert
        private_keys = [root_key, leaf_key]
        all_certificates = [root_cert, leaf_cert]
        preflight = None
    elif chain_label == CHAIN_LONG_MLDSA65:
        root_cert, root_key = pq.authority(openssl, work, "ML-DSA-65")
        ca65_1 = memory_pq.create_intermediate(
            openssl, work, (root_cert, root_key), "ML-DSA-65", 3, "armor-daemon-ca65-1",
        )
        ca65_2 = memory_pq.create_intermediate(
            openssl, work, ca65_1, "ML-DSA-65", 2, "armor-daemon-ca65-2",
        )
        ca65_3 = memory_pq.create_intermediate(
            openssl, work, ca65_2, "ML-DSA-65", 1, "armor-daemon-ca65-3",
        )
        ca44 = memory_pq.create_intermediate(
            openssl, work, ca65_3, "ML-DSA-44", 0, "armor-daemon-ca44",
        )
        leaf_cert, leaf_key = pq.leaf(openssl, work, "ED25519", ca44)

        memory_pq.verify_ca(openssl, ca65_1[0], ca65_1[1], "ML-DSA-65", "ML-DSA-65", 3)
        memory_pq.verify_ca(openssl, ca65_2[0], ca65_2[1], "ML-DSA-65", "ML-DSA-65", 2)
        memory_pq.verify_ca(openssl, ca65_3[0], ca65_3[1], "ML-DSA-65", "ML-DSA-65", 1)
        memory_pq.verify_ca(openssl, ca44[0], ca44[1], "ML-DSA-44", "ML-DSA-65", 0)

        ordered_intermediates = (ca44[0], ca65_3[0], ca65_2[0], ca65_1[0])
        identity_cert = work / "long-mldsa65-server-chain.pem"
        identity_cert.write_bytes(b"".join(path.read_bytes() for path in (leaf_cert, *ordered_intermediates)))
        preflight = preflight_long_chain(openssl, work, root_cert, leaf_cert, ordered_intermediates)
        presented_specs = [
            ("leaf", leaf_cert),
            ("ca44-pathlen0", ca44[0]),
            ("ca65-3-pathlen1", ca65_3[0]),
            ("ca65-2-pathlen2", ca65_2[0]),
            ("ca65-1-pathlen3", ca65_1[0]),
        ]
        private_keys = [root_key, ca65_1[1], ca65_2[1], ca65_3[1], ca44[1], leaf_key]
        all_certificates = [root_cert, leaf_cert, ca65_1[0], ca65_2[0], ca65_3[0], ca44[0], identity_cert]
    else:
        raise ValueError("unsupported certificate chain")

    for path in (*all_certificates, *private_keys):
        os.chmod(path, 0o600)

    presented = tuple((label, pem_der(path)) for label, path in presented_specs)
    root_der = pem_der(root_cert)
    expected_presented = tuple(der for _, der in presented)
    expected_verified = (*expected_presented, root_der)
    manifest = build_chain_manifest(chain_label, presented, ("root", root_der))
    if preflight is not None:
        manifest["openssl_preflight"] = preflight
        require(
            manifest["presented_certificate_count"] == 5
            and manifest["verified_certificate_count"] == 6
            and manifest["presented_der_bytes"] > 16384,
            "long ML-DSA certificate chain did not exceed the expected 16 KiB boundary",
        )
    return (identity_cert, leaf_key), root_cert, expected_presented, expected_verified, manifest


def resolve_openssl(value: str) -> str:
    candidate = Path(value)
    if candidate.is_absolute() or "/" in value:
        return str(candidate.resolve(strict=True))
    found = shutil.which(value)
    require(found is not None, "could not locate the requested OpenSSL executable")
    return str(Path(found).resolve(strict=True))


def set_daemon_stack_limit() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    wanted = 64 * 1024 * 1024
    ceiling = hard if hard > 0 else wanted
    try:
        resource.setrlimit(resource.RLIMIT_STACK, (min(wanted, ceiling), hard))
    except (ValueError, OSError):
        pass


def prepare_daemon_child(original_signal_mask: set[signal.Signals]) -> None:
    set_daemon_stack_limit()
    child_mask = original_signal_mask - {signal.SIGTERM, signal.SIGINT}
    signal.pthread_sigmask(signal.SIG_SETMASK, child_mask)


def reserve_loopback_ports(count: int) -> tuple[list[socket.socket], tuple[int, ...]]:
    reservations: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reservation.bind((HOST, 0))
            port = int(reservation.getsockname()[1])
            require(port not in ports, "kernel returned a duplicate loopback port")
            reservations.append(reservation)
            ports.append(port)
        return reservations, tuple(ports)
    except BaseException:
        for reservation in reservations:
            reservation.close()
        raise


def daemon_config(work: Path, irc_port: int, tls_port: int, group: dict[str, Any],
                  identity: tuple[Path, Path]) -> Path:
    certificate, key = identity
    hybrid = group["id"] == 0x11EC
    lines = [
        "[node]",
        "id = 1",
        "[network]",
        f'server_name = "{SERVER_NAME}"',
        "[limits]",
        "num_shards = 1",
        "[listen]",
        f'host = "{HOST}"',
        f"irc = {irc_port}",
        "[tls]",
        "enabled = true",
        f"port = {tls_port}",
        f'cert_path = "{certificate.as_posix()}"',
        f'key_path = "{key.as_posix()}"',
        f'dns_name = "{TLS_NAME}"',
        "enable_tls12 = false",
        f"require_hybrid_kex = {'true' if hybrid else 'false'}",
        f'groups = ["{group["config_name"]}"]',
        'alpn = ["irc"]',
        "enable_resumption = false",
    ]
    path = work / "daemon.toml"
    path.write_text("\n".join(lines) + "\n", encoding="ascii")
    os.chmod(path, 0o600)
    return path


class Daemon:
    def __init__(self, proc: subprocess.Popen[bytes], irc_port: int, tls_port: int,
                 log_path: Path):
        self.proc = proc
        self.irc_port = irc_port
        self.tls_port = tls_port
        self.log_path = log_path

    def check_running(self, stage: str) -> None:
        if self.proc.poll() is not None:
            raise RuntimeError(f"daemon exited during {stage} (status {self.proc.returncode})")

    def close(self) -> None:
        ech.reap_child_process(self.proc)


def launch_daemon(binary: Path, work: Path, group: dict[str, Any],
                  identity: tuple[Path, Path]) -> Daemon:
    reservations, ports = reserve_loopback_ports(2)
    irc_port, tls_port = ports
    log_path = work / "daemon.log"
    proc: subprocess.Popen[bytes] | None = None
    try:
        config = daemon_config(work, irc_port, tls_port, group, identity)
        ech.check_config(binary, config, work)
        for reservation in reservations:
            reservation.close()
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
        try:
            with log_path.open("wb") as log:
                proc = subprocess.Popen(
                    (str(binary), str(config)),
                    cwd=work,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    preexec_fn=lambda: prepare_daemon_child(previous_mask),
                )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        ech.wait_listener_endpoint_inodes(proc, (irc_port, tls_port), timeout=20.0)
        daemon = Daemon(proc, irc_port, tls_port, log_path)
        wait_daemon_ready(daemon)
        return daemon
    except BaseException:
        for reservation in reservations:
            try:
                reservation.close()
            except OSError:
                pass
        if proc is not None:
            ech.reap_child_process(proc)
        raise


def wait_daemon_ready(daemon: Daemon, timeout: float = 30.0) -> None:
    marker = f"onyx-server: listening on {HOST}:{daemon.irc_port} ".encode("ascii")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        daemon.check_running("startup readiness")
        try:
            if marker in daemon.log_path.read_bytes():
                return
        except FileNotFoundError:
            pass
        time.sleep(0.025)
    raise TimeoutError("daemon did not emit its ready banner before the startup deadline")


def read_proc_memory(pid: int) -> dict[str, int]:
    status_path = Path(f"/proc/{pid}/status")
    result: dict[str, int] = {}
    with status_path.open("r", encoding="ascii") as status:
        for line in status:
            if line.startswith("VmRSS:") or line.startswith("VmHWM:"):
                parts = line.split()
                require(len(parts) == 3 and parts[2] == "kB",
                        "unexpected Linux /proc status memory unit")
                result["vmrss_kib" if parts[0] == "VmRSS:" else "vmhwm_kib"] = int(parts[1])
    require("vmrss_kib" in result and "vmhwm_kib" in result,
            "Linux /proc status omitted VmRSS or VmHWM")
    return result


def memory_snapshot(daemon: Daemon, stage: str, baseline: dict[str, int] | None) -> dict[str, Any]:
    daemon.check_running(stage)
    current = read_proc_memory(daemon.proc.pid)
    return {
        "stage": stage,
        **current,
        "delta_vmrss_kib": None if baseline is None else current["vmrss_kib"] - baseline["vmrss_kib"],
        "delta_vmhwm_kib": None if baseline is None else current["vmhwm_kib"] - baseline["vmhwm_kib"],
    }


def read_u16(data: bytes, pos: int, label: str) -> tuple[int, int]:
    require(pos + 2 <= len(data), f"truncated TLS {label}")
    return int.from_bytes(data[pos:pos + 2], "big"), pos + 2


def parse_extensions(data: bytes, label: str) -> dict[int, bytes]:
    total, pos = read_u16(data, 0, f"{label} extension vector")
    require(pos + total == len(data), f"bad TLS {label} extension vector length")
    end = pos + total
    extensions: dict[int, bytes] = {}
    while pos < end:
        extension_id, pos = read_u16(data, pos, f"{label} extension id")
        length, pos = read_u16(data, pos, f"{label} extension length")
        require(pos + length <= end, f"truncated TLS {label} extension")
        require(extension_id not in extensions, f"duplicate TLS {label} extension")
        extensions[extension_id] = data[pos:pos + length]
        pos += length
    require(pos == end, f"bad TLS {label} extension boundary")
    return extensions


def parse_handshake_message(data: bytes, message_type: int, label: str) -> bytes:
    require(len(data) >= 4 and data[0] == message_type,
            f"TLS {label} callback did not contain its handshake header")
    length = int.from_bytes(data[1:4], "big")
    require(length == len(data) - 4, f"TLS {label} handshake length mismatch")
    return data[4:]


def vector8(data: bytes, pos: int, label: str) -> tuple[bytes, int]:
    require(pos < len(data), f"truncated TLS {label} vector")
    length = data[pos]
    pos += 1
    require(pos + length <= len(data), f"truncated TLS {label} vector body")
    return data[pos:pos + length], pos + length


def vector16(data: bytes, pos: int, label: str) -> tuple[bytes, int]:
    length, pos = read_u16(data, pos, f"{label} vector length")
    require(pos + length <= len(data), f"truncated TLS {label} vector body")
    return data[pos:pos + length], pos + length


def parse_key_shares(payload: bytes, label: str) -> dict[int, int]:
    body, pos = vector16(payload, 0, f"{label} key_share")
    require(pos == len(payload), f"trailing TLS {label} key_share bytes")
    shares: dict[int, int] = {}
    cursor = 0
    while cursor < len(body):
        group_id, cursor = read_u16(body, cursor, f"{label} key_share group")
        key_length, cursor = read_u16(body, cursor, f"{label} key_share length")
        require(key_length > 0 and cursor + key_length <= len(body),
                f"bad TLS {label} key_share declared length")
        require(group_id not in shares, f"duplicate TLS {label} key_share group")
        shares[group_id] = key_length
        cursor += key_length
    require(cursor == len(body), f"bad TLS {label} key_share boundary")
    return shares


def parse_client_hello(data: bytes) -> dict[str, Any]:
    body = parse_handshake_message(data, 1, "ClientHello")
    require(len(body) >= 34, "truncated TLS ClientHello fixed fields")
    pos = 34
    _, pos = vector8(body, pos, "ClientHello session id")
    cipher_suites, pos = vector16(body, pos, "ClientHello cipher suites")
    require(len(cipher_suites) > 0 and len(cipher_suites) % 2 == 0,
            "bad TLS ClientHello cipher suite vector")
    _, pos = vector8(body, pos, "ClientHello compression methods")
    ext_data, pos = vector16(body, pos, "ClientHello extensions")
    require(pos == len(body), "trailing TLS ClientHello bytes")
    extensions = parse_extensions(len(ext_data).to_bytes(2, "big") + ext_data, "ClientHello")
    groups_payload = extensions.get(10)
    require(groups_payload is not None, "TLS ClientHello omitted supported_groups")
    supported, end = vector16(groups_payload, 0, "ClientHello supported_groups")
    require(end == len(groups_payload) and len(supported) % 2 == 0,
            "bad TLS ClientHello supported_groups vector")
    supported_ids = [int.from_bytes(supported[pos:pos + 2], "big")
                     for pos in range(0, len(supported), 2)]
    require(len(set(supported_ids)) == len(supported_ids),
            "duplicate TLS ClientHello supported group")
    shares_payload = extensions.get(51)
    require(shares_payload is not None, "TLS ClientHello omitted key_share")
    shares = parse_key_shares(shares_payload, "ClientHello")
    return {
        "supported_group_ids": supported_ids,
        "direct_share_lengths": {str(group_id): length for group_id, length in sorted(shares.items())},
    }


def parse_server_hello(data: bytes) -> dict[str, Any]:
    body = parse_handshake_message(data, 2, "ServerHello")
    require(len(body) >= 38, "truncated TLS ServerHello fixed fields")
    random = body[2:34]
    hrr_random = bytes.fromhex(
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
    )
    if random == hrr_random:
        return {"hello_retry_request": True}
    pos = 34
    _, pos = vector8(body, pos, "ServerHello session id")
    require(pos + 3 <= len(body), "truncated TLS ServerHello cipher fields")
    pos += 3
    ext_data, pos = vector16(body, pos, "ServerHello extensions")
    require(pos == len(body), "trailing TLS ServerHello bytes")
    extensions = parse_extensions(len(ext_data).to_bytes(2, "big") + ext_data, "ServerHello")
    require(extensions.get(43) == b"\x03\x04", "ServerHello did not select TLS 1.3")
    key_share = extensions.get(51)
    require(key_share is not None and len(key_share) >= 4,
            "ServerHello omitted a complete key_share")
    group_id = int.from_bytes(key_share[:2], "big")
    key_length = int.from_bytes(key_share[2:4], "big")
    require(key_length > 0 and key_length == len(key_share) - 4,
            "ServerHello key_share declared length mismatch")
    return {
        "hello_retry_request": False,
        "selected_group_id": group_id,
        "server_share_length": key_length,
    }


def parse_certificate_verify(data: bytes) -> dict[str, int]:
    body = parse_handshake_message(data, 15, "CertificateVerify")
    scheme, pos = read_u16(body, 0, "CertificateVerify signature scheme")
    signature, pos = vector16(body, pos, "CertificateVerify signature")
    require(pos == len(body), "trailing TLS CertificateVerify bytes")
    return {"signature_scheme_id": scheme, "signature_length": len(signature)}


class HandshakeTrace:
    def __init__(self, finish_gate: "StageGate | None", abort_workers: Any):
        self.finish_gate = finish_gate
        self.abort_workers = abort_workers
        self.client_hellos: list[dict[str, Any]] = []
        self.server_hellos: list[dict[str, Any]] = []
        self.hello_retry_request_count = 0
        self.server_certificate_verifies: list[dict[str, int]] = []
        self.server_finished_count = 0
        self.errors: list[str] = []
        self.lock = threading.Lock()

    def fail(self, message: str) -> None:
        with self.lock:
            self.errors.append(message)
        self.abort_workers(message)

    def callback(self, _connection: Any, direction: str, _version: Any,
                 content_type: Any, message_type: Any, data: bytes) -> None:
        try:
            if int(content_type) != 22:
                return
            kind = int(message_type)
            if direction == "write" and kind == 1:
                self.client_hellos.append(parse_client_hello(bytes(data)))
            elif direction == "read" and kind == 2:
                hello = parse_server_hello(bytes(data))
                if hello["hello_retry_request"]:
                    self.hello_retry_request_count += 1
                else:
                    self.server_hellos.append(hello)
            elif direction == "read" and kind == 15:
                self.server_certificate_verifies.append(parse_certificate_verify(bytes(data)))
            elif direction == "read" and kind == 20:
                self.server_finished_count += 1
                if self.finish_gate is not None:
                    self.finish_gate.worker_wait()
        except BaseException as exc:
            self.fail(f"TLS message callback failed ({type(exc).__name__}: {str(exc)[:120]})")


def make_context(ca_file: Path, trace: HandshakeTrace) -> ssl.SSLContext:
    require(hasattr(ssl.SSLContext, "_msg_callback"),
            "CPython does not expose SSLContext._msg_callback")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_verify_locations(cafile=str(ca_file))
    context.set_alpn_protocols([ALPN])
    context._msg_callback = trace.callback
    return context


def verify_tls(client: ssl.SSLSocket, trace: HandshakeTrace, group: dict[str, Any],
               expected_leaf_der: bytes, expected_presented_chain: tuple[bytes, ...],
               expected_verified_chain: tuple[bytes, ...], chain_label: str) -> dict[str, Any]:
    require(client.version() == "TLSv1.3", "client did not verify TLS 1.3")
    require(client.selected_alpn_protocol() == ALPN, "client did not negotiate ALPN irc")
    require(client.session_reused is False, "unexpected resumed TLS session")
    require(client.getpeercert(binary_form=True) == expected_leaf_der,
            "verified TLS peer DER differed from the generated leaf")
    require(hasattr(client, "get_unverified_chain") and hasattr(client, "get_verified_chain"),
            "CPython does not expose presented and verified TLS peer chains")
    presented_chain = tuple(bytes(cert) for cert in client.get_unverified_chain())
    verified_chain = tuple(bytes(cert) for cert in client.get_verified_chain())
    require(
        presented_chain == expected_presented_chain,
        "TLS peer presented certificate DER differed in count, bytes, or order",
    )
    require(
        verified_chain == expected_verified_chain,
        "TLS verified certificate DER differed in count, bytes, or order",
    )
    require(len(trace.client_hellos) == 1 and len(trace.server_hellos) == 1,
            "TLS callback did not retain exactly one ClientHello and ServerHello")
    require(trace.hello_retry_request_count == 0, "TLS callback observed a HelloRetryRequest")
    hello = trace.client_hellos[0]
    server_hello = trace.server_hellos[0]
    require(CLIENT_GROUPS <= set(hello["supported_group_ids"]),
            "default ClientHello omitted a required supported group")
    direct_shares = {int(group_id) for group_id in hello["direct_share_lengths"]}
    require(CLIENT_GROUPS <= direct_shares,
            "default ClientHello did not send direct shares for both required groups")
    require(server_hello["selected_group_id"] == group["id"],
            "ServerHello selected a group different from the single configured group")
    require(
        len(trace.server_certificate_verifies) == 1
        and trace.server_certificate_verifies[0]["signature_scheme_id"] == 0x0807
        and trace.server_certificate_verifies[0]["signature_length"] == 64,
        "TLS callback did not observe one 64-byte Ed25519 CertificateVerify",
    )
    require(trace.server_finished_count == 1, "TLS callback did not observe exactly one server Finished")
    require(not trace.errors, "TLS callback failed: " + (trace.errors[0] if trace.errors else "unknown error"))
    return {
        "tls_version": "TLSv1.3",
        "alpn": ALPN,
        "session_reused": False,
        "peer_der_verified": True,
        "certificate_chain": chain_label,
        "presented_certificate_count": len(presented_chain),
        "verified_certificate_count": len(verified_chain),
        "presented_der_bytes": sum(map(len, presented_chain)),
        "verified_der_bytes": sum(map(len, verified_chain)),
        "client_supported_group_ids": hello["supported_group_ids"],
        "client_direct_share_lengths": hello["direct_share_lengths"],
        "selected_group_id": server_hello["selected_group_id"],
        "server_share_length": server_hello["server_share_length"],
        "client_hello_count": len(trace.client_hellos),
        "server_hello_count": len(trace.server_hellos),
        "hello_retry_request_count": trace.hello_retry_request_count,
        "certificate_verify_count": len(trace.server_certificate_verifies),
        "certificate_verify_scheme_id": trace.server_certificate_verifies[0]["signature_scheme_id"],
        "certificate_verify_signature_bytes": trace.server_certificate_verifies[0]["signature_length"],
        "server_finished_count": trace.server_finished_count,
    }


class StageGate:
    """Two N+1 barriers keep workers at a stage until the coordinator samples."""

    def __init__(self, worker_count: int, timeout: float = GATE_TIMEOUT_S):
        self.arrived = threading.Barrier(worker_count + 1, timeout=timeout)
        self.released = threading.Barrier(worker_count + 1, timeout=timeout)

    def worker_wait(self) -> None:
        self.arrived.wait()
        self.released.wait()

    def coordinator_wait(self, action: Any) -> Any:
        self.arrived.wait()
        try:
            return action()
        finally:
            self.released.wait()

    def abort(self) -> None:
        self.arrived.abort()
        self.released.abort()


class IRCReader:
    def __init__(self, client: ssl.SSLSocket, daemon: Daemon, abort_event: threading.Event):
        self.client = client
        self.daemon = daemon
        self.abort_event = abort_event
        self.buffer = bytearray()

    def line(self, deadline: float) -> bytes:
        while True:
            split = self.buffer.find(b"\r\n")
            if split >= 0:
                require(split <= 510, "IRC line exceeded the 512-byte wire limit")
                result = bytes(self.buffer[:split])
                del self.buffer[:split + 2]
                return result
            require(len(self.buffer) <= MAX_IRC_BUFFER, "IRC receive buffer exceeded its bound")
            if self.abort_event.is_set():
                raise RuntimeError("peer cohort aborted")
            self.daemon.check_running("IRC response")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "IRC response deadline expired")
            self.client.settimeout(min(0.25, remaining))
            try:
                block = self.client.recv(4096)
            except socket.timeout:
                continue
            require(bool(block), "TLS IRC peer closed before the expected response")
            self.buffer.extend(block)


class Worker:
    def __init__(self, index: int, count: int, group: dict[str, Any], daemon: Daemon,
                 context: ssl.SSLContext, trace: HandshakeTrace, raw: socket.socket,
                 gates: list[StageGate], abort_event: threading.Event,
                 abort_workers: Any, expected_leaf_der: bytes, cohort: str):
        self.index = index
        self.count = count
        self.group = group
        self.daemon = daemon
        self.context = context
        self.trace = trace
        self.raw: socket.socket | None = raw
        self.tls: ssl.SSLSocket | None = None
        self.gates = gates
        self.abort_event = abort_event
        self.abort_workers = abort_workers
        self.expected_leaf_der = expected_leaf_der
        self.expected_presented_chain: tuple[bytes, ...] = ()
        self.expected_verified_chain: tuple[bytes, ...] = ()
        self.chain_label = CHAIN_SHORT
        self.cohort = cohort
        self.thread: threading.Thread | None = None
        self.error: str | None = None
        self.result: dict[str, Any] | None = None

    def fail(self, exc: BaseException) -> None:
        self.error = type(exc).__name__
        self.abort_workers(self.error)

    def close_sockets(self) -> None:
        for resource in (self.tls, self.raw):
            if resource is not None:
                try:
                    resource.close()
                except OSError:
                    pass

    def _connect_and_tls(self) -> dict[str, Any]:
        assert self.raw is not None
        self.raw.settimeout(CONNECT_TIMEOUT_S)
        connect_start_ns = time.monotonic_ns()
        self.raw.connect((HOST, self.daemon.tls_port))
        connected_ns = time.monotonic_ns()
        self.tls = self.context.wrap_socket(
            self.raw,
            server_hostname=TLS_NAME,
            do_handshake_on_connect=False,
        )
        self.raw = None
        self.tls.settimeout(HANDSHAKE_TIMEOUT_S)
        handshake_start_ns = time.monotonic_ns()
        self.tls.do_handshake()
        tls_verified_ns = time.monotonic_ns()
        observation = verify_tls(
            self.tls,
            self.trace,
            self.group,
            self.expected_leaf_der,
            self.expected_presented_chain,
            self.expected_verified_chain,
            self.chain_label,
        )
        return {
            "index": self.index,
            "nick": f"adm{self.count}{self.index}",
            "connect_start_monotonic_ns": connect_start_ns,
            "connected_monotonic_ns": connected_ns,
            "handshake_start_monotonic_ns": handshake_start_ns,
            "tls_verified_monotonic_ns": tls_verified_ns,
            "tcp_connect_ns": connected_ns - connect_start_ns,
            "tls_handshake_ns": tls_verified_ns - handshake_start_ns,
            "connect_to_verified_tls_ns": tls_verified_ns - connect_start_ns,
            **observation,
        }

    def _register_and_ping(self, result: dict[str, Any], *, include_timings: bool = True) -> None:
        assert self.tls is not None
        nick = result["nick"].encode("ascii")
        nonce = f"measure-{self.count}-{self.index}-{time.monotonic_ns()}".encode("ascii")
        reader = IRCReader(self.tls, self.daemon, self.abort_event)
        registration_start = time.monotonic_ns()
        self.tls.sendall(b"NICK " + nick + b"\r\nUSER " + nick +
                         b" 0 * :Armor daemon measurement\r\n")
        deadline = time.monotonic() + IRC_TIMEOUT_S
        welcome_ns: int | None = None
        ping_sent_ns: int | None = None
        pong_ns: int | None = None
        expected_welcome = b":" + SERVER_NAME.encode("ascii") + b" 001 " + nick + b" "
        expected_pong = b":" + SERVER_NAME.encode("ascii") + b" PONG " + SERVER_NAME.encode("ascii") + b" :" + nonce
        while pong_ns is None:
            line = reader.line(deadline)
            if line.startswith(b"PING "):
                self.tls.sendall(b"PONG " + line[5:] + b"\r\n")
            if welcome_ns is None and line.startswith(expected_welcome):
                welcome_ns = time.monotonic_ns()
                ping_sent_ns = time.monotonic_ns()
                self.tls.sendall(b"PING :" + nonce + b"\r\n")
            elif line == expected_pong:
                require(welcome_ns is not None and ping_sent_ns is not None,
                        "received matching PONG before exact IRC 001")
                pong_ns = time.monotonic_ns()
        require(welcome_ns is not None and ping_sent_ns is not None and pong_ns is not None,
                "did not observe exact IRC registration and PONG")
        if not include_timings:
            result["registered_and_exact_pong_verified"] = True
            return
        result.update({
            "registration_start_monotonic_ns": registration_start,
            "irc_001_monotonic_ns": welcome_ns,
            "ping_sent_monotonic_ns": ping_sent_ns,
            "first_pong_monotonic_ns": pong_ns,
            "registration_to_001_ns": welcome_ns - registration_start,
            "verified_tls_to_001_ns": welcome_ns - result["tls_verified_monotonic_ns"],
            "verified_tls_to_first_pong_ns": pong_ns - result["tls_verified_monotonic_ns"],
            "ping_round_trip_ns": pong_ns - ping_sent_ns,
            "connect_to_001_ns": welcome_ns - result["connect_start_monotonic_ns"],
            "connect_to_first_pong_ns": pong_ns - result["connect_start_monotonic_ns"],
        })

    def run_timing(self, start_barrier: threading.Barrier) -> None:
        try:
            start_barrier.wait()
            result = self._connect_and_tls()
            self._register_and_ping(result)
            self.result = result
        except BaseException as exc:
            self.fail(exc)

    def run_memory(self) -> None:
        try:
            assert len(self.gates) == 4
            assert self.raw is not None
            self.raw.settimeout(CONNECT_TIMEOUT_S)
            self.raw.connect((HOST, self.daemon.tls_port))
            self.gates[0].worker_wait()
            self.tls = self.context.wrap_socket(
                self.raw,
                server_hostname=TLS_NAME,
                do_handshake_on_connect=False,
            )
            self.raw = None
            self.tls.settimeout(HANDSHAKE_TIMEOUT_S)
            self.tls.do_handshake()
            observation = verify_tls(
                self.tls,
                self.trace,
                self.group,
                self.expected_leaf_der,
                self.expected_presented_chain,
                self.expected_verified_chain,
                self.chain_label,
            )
            result: dict[str, Any] = {
                "index": self.index,
                "nick": f"adm{self.count}{self.index}",
                "tls_verified_monotonic_ns": time.monotonic_ns(),
                **observation,
            }
            self.gates[2].worker_wait()
            self._register_and_ping(result, include_timings=False)
            self.gates[3].worker_wait()
            self.result = result
        except BaseException as exc:
            self.fail(exc)


class BatchControl:
    def __init__(self):
        self.abort_event = threading.Event()
        self.lock = threading.Lock()
        self.errors: list[str] = []
        self.gates: list[Any] = []

    def add_gate(self, gate: Any) -> None:
        self.gates.append(gate)

    def abort(self, reason: str) -> None:
        with self.lock:
            self.errors.append(reason)
        self.abort_event.set()
        for gate in self.gates:
            try:
                gate.abort()
            except BaseException:
                pass


def make_workers(count: int, group: dict[str, Any], daemon: Daemon, ca_file: Path,
                 expected_leaf_der: bytes, expected_presented_chain: tuple[bytes, ...],
                 expected_verified_chain: tuple[bytes, ...], chain_label: str,
                 cohort: str, control: BatchControl, gates: list[StageGate]) -> list[Worker]:
    workers: list[Worker] = []
    for index in range(count):
        trace = HandshakeTrace(gates[1] if cohort == "memory" else None, control.abort)
        context = make_context(ca_file, trace)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        worker = Worker(index, count, group, daemon, context, trace, raw, gates,
                        control.abort_event, control.abort, expected_leaf_der, cohort)
        worker.expected_presented_chain = expected_presented_chain
        worker.expected_verified_chain = expected_verified_chain
        worker.chain_label = chain_label
        workers.append(worker)
    return workers


def wait_workers(workers: list[Worker], control: BatchControl,
                 timeout: float = BATCH_TIMEOUT_S) -> None:
    deadline = time.monotonic() + timeout
    for worker in workers:
        assert worker.thread is not None
        worker.thread.join(max(0, deadline - time.monotonic()))
    alive = [worker for worker in workers if worker.thread is not None and worker.thread.is_alive()]
    if alive:
        control.abort("worker join deadline expired")
        for worker in workers:
            worker.close_sockets()
        for worker in alive:
            assert worker.thread is not None
            worker.thread.join(2.0)
        raise RuntimeError("one or more client workers did not exit after cleanup")
    if control.errors:
        raise RuntimeError("client cohort aborted: " + control.errors[0])
    errors = [worker.error for worker in workers if worker.error]
    if errors:
        raise RuntimeError("client cohort failed: " + errors[0])


def cleanup_workers(workers: list[Worker], control: BatchControl) -> None:
    control.abort("cohort cleanup")
    for worker in workers:
        worker.close_sockets()
    deadline = time.monotonic() + 5.0
    for worker in workers:
        if worker.thread is not None:
            worker.thread.join(max(0, deadline - time.monotonic()))
    if any(worker.thread is not None and worker.thread.is_alive() for worker in workers):
        raise RuntimeError("client worker remained live during cohort cleanup")


def run_timing_cohort(binary: Path, work: Path, group: dict[str, Any], count: int,
                      identity: tuple[Path, Path], ca_file: Path, expected_leaf_der: bytes,
                      expected_presented_chain: tuple[bytes, ...],
                      expected_verified_chain: tuple[bytes, ...], chain_label: str) -> dict[str, Any]:
    daemon: Daemon | None = None
    workers: list[Worker] = []
    control = BatchControl()
    start_barrier = threading.Barrier(count + 1, timeout=GATE_TIMEOUT_S)
    control.add_gate(start_barrier)
    try:
        daemon = launch_daemon(binary, work, group, identity)
        workers = make_workers(
            count, group, daemon, ca_file, expected_leaf_der, expected_presented_chain,
            expected_verified_chain, chain_label, "timing", control, [],
        )
        for worker in workers:
            thread = threading.Thread(target=worker.run_timing, args=(start_barrier,),
                                      name=f"armor-daemon-timing-{worker.index}", daemon=False)
            worker.thread = thread
            thread.start()
        start_barrier.wait()
        wait_workers(workers, control)
        clients = [worker.result for worker in workers]
        require(all(client is not None for client in clients), "missing timing worker result")
        return {
            "cohort": "timing",
            "group": group["name"],
            "chain": chain_label,
            "configured_group_id": group["id"],
            "client_count": count,
            "clients": clients,
        }
    except BaseException:
        control.abort("timing cohort failed")
        raise
    finally:
        try:
            cleanup_workers(workers, control)
        finally:
            if daemon is not None:
                daemon.close()


def run_memory_cohort(binary: Path, work: Path, group: dict[str, Any], count: int,
                      identity: tuple[Path, Path], ca_file: Path, expected_leaf_der: bytes,
                      expected_presented_chain: tuple[bytes, ...],
                      expected_verified_chain: tuple[bytes, ...], chain_label: str) -> dict[str, Any]:
    daemon: Daemon | None = None
    workers: list[Worker] = []
    control = BatchControl()
    gates = [StageGate(count) for _ in range(4)]
    for gate in gates:
        control.add_gate(gate)
    try:
        daemon = launch_daemon(binary, work, group, identity)
        idle = memory_snapshot(daemon, "daemon_idle_before_clients", None)
        baseline = {"vmrss_kib": idle["vmrss_kib"], "vmhwm_kib": idle["vmhwm_kib"]}
        workers = make_workers(
            count, group, daemon, ca_file, expected_leaf_der, expected_presented_chain,
            expected_verified_chain, chain_label, "memory", control, gates,
        )
        for worker in workers:
            thread = threading.Thread(target=worker.run_memory,
                                      name=f"armor-daemon-memory-{worker.index}", daemon=False)
            worker.thread = thread
            thread.start()
        snapshots = [idle]
        snapshots.append(gates[0].coordinator_wait(
            lambda: memory_snapshot(daemon, "all_tcp_connected_before_tls", baseline)))
        snapshots.append(gates[1].coordinator_wait(
            lambda: memory_snapshot(daemon, "all_server_finished_callbacks_held", baseline)))
        snapshots.append(gates[2].coordinator_wait(
            lambda: memory_snapshot(daemon, "all_verified_tls_sessions_held_open", baseline)))
        snapshots.append(gates[3].coordinator_wait(
            lambda: memory_snapshot(daemon, "all_registered_exact_pong_sessions_held_open", baseline)))
        wait_workers(workers, control)
        clients = [worker.result for worker in workers]
        require(all(client is not None for client in clients), "missing memory worker result")
        return {
            "cohort": "memory",
            "group": group["name"],
            "chain": chain_label,
            "configured_group_id": group["id"],
            "client_count": count,
            "memory_unit": "KiB",
            "memory_source": "Linux /proc/<pid>/status VmRSS and VmHWM; kB fields are reported as KiB",
            "snapshots": snapshots,
            "clients": clients,
        }
    except BaseException:
        control.abort("memory cohort failed")
        raise
    finally:
        try:
            cleanup_workers(workers, control)
        finally:
            if daemon is not None:
                daemon.close()


def run_cohort(binary: Path, root: Path, group: dict[str, Any], count: int,
               cohort: str, identity: tuple[Path, Path], ca_file: Path, expected_leaf_der: bytes,
               expected_presented_chain: tuple[bytes, ...],
               expected_verified_chain: tuple[bytes, ...], chain_label: str) -> dict[str, Any]:
    work = root / f"{cohort}-{group['name']}-{count}-{time.monotonic_ns()}"
    work.mkdir(mode=0o700)
    if cohort == "timing":
        return run_timing_cohort(
            binary, work, group, count, identity, ca_file, expected_leaf_der,
            expected_presented_chain, expected_verified_chain, chain_label,
        )
    return run_memory_cohort(
        binary, work, group, count, identity, ca_file, expected_leaf_der,
        expected_presented_chain, expected_verified_chain, chain_label,
    )


def version_text(binary: Path) -> str:
    result = subprocess.run((str(binary), "--version"), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=10, text=True)
    require(result.returncode == 0 and not (result.stdout and result.stderr),
            "could not read the local daemon version")
    return (result.stdout or result.stderr).strip()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=ROOT / "zig-out/bin/onyx-server")
    parser.add_argument("--openssl", default="/usr/bin/openssl")
    parser.add_argument("--scratch-dir", type=Path,
                        default=ROOT / ".zig-cache")
    parser.add_argument(
        "--chain",
        choices=CHAIN_CHOICES,
        default=CHAIN_SHORT,
        help="certificate profile (default: short Ed25519 CA and leaf)",
    )
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()
    require(sys.platform.startswith("linux") and Path("/proc/self/status").is_file(),
            "Linux /proc is required for daemon RSS measurements")
    require(hasattr(ssl.SSLContext, "_msg_callback"),
            "CPython SSLContext._msg_callback is required for wire group verification")
    require(hasattr(ssl.SSLSocket, "get_unverified_chain")
            and hasattr(ssl.SSLSocket, "get_verified_chain"),
            "CPython presented and verified TLS chain accessors are required")
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "daemon binary is not executable")
    openssl = resolve_openssl(args.openssl)
    openssl_version_result = subprocess.run((openssl, "version"), stdin=subprocess.DEVNULL,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            timeout=10, text=True)
    require(openssl_version_result.returncode == 0 and not openssl_version_result.stderr,
            "could not identify the local OpenSSL executable")
    openssl_version = openssl_version_result.stdout.strip()
    scratch_parent = args.scratch_dir.resolve()
    require(scratch_parent.is_dir(), "--scratch-dir must be an existing directory")
    artifact_hash = sha256(binary)
    openssl_hash = sha256(Path(openssl))
    daemon_version = version_text(binary)
    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "armor_daemon_measure",
        "provenance": {
            "daemon_version": daemon_version,
            "daemon_binary": binary.name,
            "daemon_sha256": artifact_hash,
            "openssl_binary": Path(openssl).name,
            "openssl_sha256": openssl_hash,
            "openssl_version": openssl_version,
            "python_version": sys.version.split()[0],
            "python_openssl_version": ssl.OPENSSL_VERSION,
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "kernel": platform.release(),
        },
        "units": {
            "timing": "nanoseconds from time.monotonic_ns; event timestamps are included for raw reconstruction",
            "memory": "KiB from Linux /proc/<pid>/status VmRSS and VmHWM kB fields",
            "startup_included_in_connection_timing": False,
        },
        "profile": {
            "host": HOST,
            "tls_server_name": TLS_NAME,
            "irc_server_name": SERVER_NAME,
            "chain": args.chain,
            "tls_version": "TLSv1.3",
            "alpn": ALPN,
            "client_group_policy": f"CPython {ssl.OPENSSL_VERSION} defaults; no explicit client group restriction",
            "required_client_direct_share_ids": [0x001D, 0x11EC],
            "server_groups": [
                {"name": item["name"], "id": item["id"], "config_name": item["config_name"]}
                for item in GROUPS
            ],
            "client_counts": list(CLIENT_COUNTS),
            "rounds_per_group_and_client_count": ROUNDS,
            "fresh_daemons_per_profile": 40,
            "warmup_daemon_count": 4,
            "measured_cohort_count": 36,
            "timing_client_count": 78,
            "gated_client_count": 78,
            "rss_observation_count": 90,
            "memory_cohort_pause": "each client pauses in the incoming server Finished callback at an N+1 barrier, then holds verified TLS and exact 001/PONG sessions open",
            "daemon_restart": "one fresh daemon for every warm-up or timing/memory cohort",
            "tls_verification": "CA-only trust, hostname localhost, exact presented and verified DER chains, TLS 1.3, ALPN irc, Ed25519 CertificateVerify, one Finished, session_reused false",
        },
        "warmups": [],
        "samples": [],
    }
    with tempfile.TemporaryDirectory(prefix="armor-daemon-measure-", dir=scratch_parent) as temporary:
        root = Path(temporary)
        identity, ca_file, expected_presented_chain, expected_verified_chain, chain_manifest = (
            prepare_identity(openssl, root, args.chain)
        )
        expected_leaf_der = expected_presented_chain[0]
        report["certificate_chain_manifest"] = chain_manifest
        for group in GROUPS:
            for cohort in ("timing", "memory"):
                print(f"warm-up {cohort} {group['name']} clients=1", file=sys.stderr, flush=True)
                run_cohort(
                    binary, root, group, 1, cohort, identity, ca_file, expected_leaf_der,
                    expected_presented_chain, expected_verified_chain, args.chain,
                )
                report["warmups"].append({
                    "group": group["name"],
                    "chain": args.chain,
                    "client_count": 1,
                    "cohort": cohort,
                    "measured": False,
                    "status": "passed",
                })
        for group in GROUPS:
            for count in CLIENT_COUNTS:
                for round_index in range(1, ROUNDS + 1):
                    for cohort in ("timing", "memory"):
                        print(f"measure {cohort} {group['name']} clients={count} round={round_index}",
                              file=sys.stderr, flush=True)
                        sample = run_cohort(
                            binary, root, group, count, cohort, identity, ca_file,
                            expected_leaf_der, expected_presented_chain, expected_verified_chain,
                            args.chain,
                        )
                        sample["round"] = round_index
                        report["samples"].append(sample)
    measured_clients = {
        cohort: sum(
            sample["client_count"]
            for sample in report["samples"]
            if sample["cohort"] == cohort
        )
        for cohort in ("timing", "memory")
    }
    rss_observations = sum(
        len(sample["snapshots"])
        for sample in report["samples"]
        if sample["cohort"] == "memory"
    )
    require(len(report["warmups"]) == 4, "certificate profile did not complete four excluded warm-ups")
    require(len(report["samples"]) == 36, "certificate profile did not complete 36 measured cohorts")
    require(measured_clients == {"timing": 78, "memory": 78},
            "certificate profile did not complete 78 timing and 78 gated clients")
    require(rss_observations == 90, "certificate profile did not collect 90 RSS observations")
    report["matrix"] = {
        "warmup_cohorts_excluded": len(report["warmups"]),
        "measured_cohorts": len(report["samples"]),
        "timing_clients": measured_clients["timing"],
        "gated_clients": measured_clients["memory"],
        "rss_observations": rss_observations,
        "fresh_daemons": len(report["warmups"]) + len(report["samples"]),
    }
    require(sha256(binary) == artifact_hash, "daemon binary changed during measurement")
    require(sha256(Path(openssl)) == openssl_hash, "OpenSSL executable changed during measurement")
    print(json.dumps(report, separators=(",", ":"), sort_keys=True))
    return 0


def _interrupt_handler(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _interrupt_handler)
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        sys.exit("FAIL Armor daemon measure: interrupted")
    except (OSError, RuntimeError, ValueError, ssl.SSLError, subprocess.TimeoutExpired) as exc:
        detail = str(exc)[:300]
        if any(secret in detail.upper() for secret in ("-----BEGIN", "PRIVATE KEY", "SECRET_KEY")):
            detail = "details suppressed"
        sys.exit(f"FAIL Armor daemon measure: {type(exc).__name__}: {detail}")
