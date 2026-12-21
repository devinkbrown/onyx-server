#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Exercise Onyx Server ECH/SNI certificate generations through IRC REHASH.

    python3 -B tools/armor_ech_reload.py \
        --armor zig-out/bin/armor \
        --server zig-out/bin/onyx-server

The daemon and all Armor clients run against loopback ports in a private,
disposable directory under this repository's .zig-cache. The harness never
connects to external hosts or inspects unrelated processes.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

import armor_ech_interop as ech
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
GROUP = "X25519MLKEM768"
GROUP_ID = 0x11EC
PUBLIC_NAME = "cover.example.test"
PRIVATE_NAME = "localhost"
OP_ACCOUNT = "echreload"
OP_NICK = b"echreloadop"
OWNER_NICK = b"echreloadowner"
SIGNATURE_ID = 0x0807


def fail(condition: bool, message: str, detail: str = "") -> None:
    if not condition:
        raise RuntimeError(message + (f"\n{detail[-3000:]}" if detail else ""))


def reserve_loopback_ports(count: int) -> tuple[int, ...]:
    probes: list[socket.socket] = []
    try:
        ports = []
        for _ in range(count):
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            probes.append(probe)
            ports.append(probe.getsockname()[1])
        fail(len(set(ports)) == count, "could not reserve distinct loopback ports")
        return tuple(ports)
    finally:
        for probe in probes:
            probe.close()


def atomic_write(path: Path, data: str) -> None:
    temporary = path.with_name(path.name + ".new")
    with temporary.open("w", encoding="utf-8", newline="\n") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def generated_ech(armor: Path, root: Path, label: str, config_id: int) -> tuple[Path, Path, bytes]:
    config = root / f"ech-{label}.bin"
    key = root / f"ech-{label}.key"
    pq.run(armor, "ech-gen", "-public-name", PUBLIC_NAME, "-config-id", str(config_id),
           "-config-out", config, "-key-out", key)
    raw = config.read_bytes()
    got_id = ech.validate_single_ech_config_list(raw, label)
    fail(got_id == config_id, f"Armor generated the wrong {label} ECH config ID")
    private_key = bytes.fromhex(key.read_text(encoding="ascii").strip())
    fail(len(private_key) == 32, f"Armor wrote a malformed {label} ECH private key")
    os.chmod(config, 0o600)
    os.chmod(key, 0o600)
    return config, key, raw


def merge_ech_config_lists(*lists: bytes) -> bytes:
    entries = []
    for raw in lists:
        ech.validate_single_ech_config_list(raw, "merge input")
        entries.append(raw[2:])
    body = b"".join(entries)
    fail(0 < len(body) <= 0xFFFF, "merged ECHConfigList body is out of range")
    return len(body).to_bytes(2, "big") + body


def make_generation(ssl: str, root: Path, label: str):
    generation_dir = root / f"certs-{label}"
    generation_dir.mkdir(mode=0o700)
    issuer = pq.authority(ssl, generation_dir, "ED25519")
    cover = ech.named_leaf(ssl, generation_dir, "ED25519", issuer,
                           f"{label}-cover", PUBLIC_NAME)
    private = ech.named_leaf(ssl, generation_dir, "ED25519", issuer,
                             f"{label}-private", PRIVATE_NAME)
    for path in (*issuer, *cover, *private):
        os.chmod(path, 0o600)
    return {"issuer": issuer, "cover": cover, "private": private}


def config_text(root: Path, irc_port: int, tls_port: int, generation,
                ech_entries: list[tuple[Path, Path]], node_secret: str,
                cloak_secret: str) -> str:
    cover_cert, cover_key = generation["cover"]
    private_cert, private_key = generation["private"]
    lines = [
        "[node]",
        "id = 1",
        f'secret_key = "{node_secret}"',
        "[cloak]",
        f'secret = "{cloak_secret}"',
        "[limits]",
        "num_shards = 1",
        "[listen]",
        'host = "127.0.0.1"',
        f"irc = {irc_port}",
        "[sasl]",
        "enabled = true",
        f'account_db = "{(root / "private" / "accounts.wal").as_posix()}"',
        "[accounts]",
        "pbkdf2_rounds = 10000",
        "[[oper_groups]]",
        'name = "ech_reload"',
        'privileges = ["server_rehash"]',
        "[[opers]]",
        f'account = "{OP_ACCOUNT}"',
        'class = "ech_reload"',
        "[tls]",
        "enabled = true",
        f"port = {tls_port}",
        f'cert_path = "{cover_cert.as_posix()}"',
        f'key_path = "{cover_key.as_posix()}"',
        f'dns_name = "{PUBLIC_NAME}"',
        "enable_tls12 = false",
        "require_hybrid_kex = true",
        f'groups = ["{GROUP}"]',
        'alpn = ["irc"]',
        "[[tls.sni]]",
        f'server_names = ["{PRIVATE_NAME}"]',
        f'cert_path = "{private_cert.as_posix()}"',
        f'key_path = "{private_key.as_posix()}"',
    ]
    for config, key in ech_entries:
        lines.extend((
            "[[tls.ech_keys]]",
            f'config_path = "{config.as_posix()}"',
            f'private_key = "@file:{key.as_posix()}"',
        ))
    return "\n".join(lines) + "\n"


def listener_endpoint_inodes(pid: int, ports: tuple[int, ...]) -> dict[int, int]:
    """Map exact configured loopback LISTEN endpoints to Linux table inodes."""
    proc_root = Path(f"/proc/{pid}")
    fail(proc_root.is_dir(), "daemon /proc entry disappeared")
    rows_by_port: dict[int, list[int]] = {port: [] for port in ports}
    selected_rows: list[str] = []
    ipv4_loopback = f"{int.from_bytes(socket.inet_aton('127.0.0.1'), sys.byteorder):08X}"
    mapped_address = socket.inet_pton(socket.AF_INET6, "::ffff:127.0.0.1")
    ipv4_mapped_loopback = "".join(
        f"{int.from_bytes(mapped_address[offset:offset + 4], sys.byteorder):08X}"
        for offset in range(0, len(mapped_address), 4)
    )
    for table_name, exact_addresses in (("tcp", {ipv4_loopback}),
                                        ("tcp6", {ipv4_mapped_loopback})):
        table = Path("/proc/net") / table_name
        try:
            with table.open("r", encoding="ascii") as rows:
                next(rows, None)
                for row in rows:
                    fields = row.split()
                    if len(fields) < 10 or fields[3] != "0A":
                        continue
                    try:
                        local_address, port_text = fields[1].split(":", 1)
                        local_port = int(port_text, 16)
                        inode = int(fields[9])
                    except (ValueError, IndexError):
                        continue
                    local_address = local_address.upper()
                    if local_address in exact_addresses and local_port in ports:
                        selected_rows.append(
                            f"family={table_name} addr={local_address} port={local_port} inode={inode}"
                        )
                        rows_by_port[local_port].append(inode)
        except FileNotFoundError:
            continue
    found = {port: rows[0] for port, rows in rows_by_port.items() if len(rows) == 1}
    fail(all(len(rows) == 1 for rows in rows_by_port.values()) and
         all(inode > 0 for inode in found.values()) and len(set(found.values())) == len(ports),
         "could not map each configured loopback listener endpoint to exactly one positive, distinct inode",
         f"expected_ports={ports}, matching_rows={rows_by_port}, selected={selected_rows}")
    return found


def wait_listener_endpoint_inodes(proc: subprocess.Popen, ports: tuple[int, ...],
                                  timeout: float = 20) -> dict[int, int]:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Onyx Server exited during startup with status {proc.returncode}")
        try:
            return listener_endpoint_inodes(proc.pid, ports)
        except RuntimeError as exc:
            last_error = str(exc)
            time.sleep(0.05)
    raise TimeoutError(f"Onyx Server did not open both loopback listeners: {last_error}")


def cleanup_resource(errors: list[str], label: str, callback, resource) -> None:
    try:
        callback(resource)
    except Exception as exc:
        errors.append(f"{label}:{type(exc).__name__}")
        print(f"cleanup warning: {label} failed ({type(exc).__name__})", file=sys.stderr, flush=True)


def close_resource(resource) -> None:
    resource.close()


def reap_process(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)
    fail(proc.poll() is not None, "child process did not exit after cleanup")


def reap_child_process(proc: subprocess.Popen) -> None:
    pending: BaseException | None = None
    for _ in range(2):
        try:
            reap_process(proc)
            break
        except BaseException as exc:
            if pending is None:
                pending = exc
    if pending is not None:
        raise pending


def close_client(client: "ArmorInteractiveClient") -> None:
    errors: list[str] = []
    pending: BaseException | None = None
    try:
        client.close()
    except BaseException as exc:
        errors.append(type(exc).__name__)
        pending = exc
    for _ in range(2):
        try:
            reap_process(client.proc)
            break
        except BaseException as exc:
            errors.append(type(exc).__name__)
            if pending is None:
                pending = exc
    for stream in (client.proc.stdin, client.proc.stdout):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except Exception as exc:
                errors.append(type(exc).__name__)
    if errors:
        if pending is not None and not isinstance(pending, Exception):
            raise pending
        raise RuntimeError("Armor client cleanup failed (" + ",".join(errors) + ")")
    if pending is not None:
        raise pending


def manage_resource(stack: ExitStack, errors: list[str], label: str, creator, callback,
                    termination: dict[str, int | None]):
    """Defer SIGTERM only until the resource's cleanup callback is registered."""
    termination["depth"] = int(termination["depth"] or 0) + 1
    try:
        resource = creator()
        stack.callback(cleanup_resource, errors, label, callback, resource)
    finally:
        termination["depth"] = int(termination["depth"] or 0) - 1
    pending = termination["pending"]
    if int(termination["depth"] or 0) == 0 and pending is not None:
        termination["pending"] = None
        raise SystemExit(128 + pending)
    return resource


def ensure_daemon_live(proc: subprocess.Popen, label: str) -> None:
    fail(proc.poll() is None, f"Onyx Server exited during {label}", f"exit={proc.returncode}")


class ArmorInteractiveClient:
    def __init__(self, args: tuple, label: str):
        self.label = label
        self.proc = subprocess.Popen(
            [str(arg) for arg in args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self.buffer = bytearray()
        self.lines: list[bytes] = []

    def send(self, line: bytes) -> None:
        fail(self.proc.stdin is not None, f"{self.label} client stdin is closed")
        fail(self.proc.poll() is None, f"{self.label} client exited before command")
        self.proc.stdin.write(line + b"\r\n")
        self.proc.stdin.flush()

    def _read_available(self, timeout: float) -> None:
        fail(self.proc.stdout is not None, f"{self.label} client stdout is closed")
        ready, _, _ = select.select([self.proc.stdout.fileno()], [], [], max(0.0, timeout))
        if not ready:
            return
        chunk = os.read(self.proc.stdout.fileno(), 65536)
        if not chunk:
            raise ConnectionError(f"{self.label} Armor client closed its output")
        self.buffer.extend(chunk)
        while b"\n" in self.buffer:
            raw, _, rest = self.buffer.partition(b"\n")
            self.buffer = bytearray(rest)
            line = raw.rstrip(b"\r")
            self.lines.append(line)
            if line.startswith(b"PING "):
                self.send(b"PONG " + line[5:])

    def wait_for(self, marker: bytes, start: int = 0, timeout: float = 15) -> bytes:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for line in self.lines[start:]:
                if marker in line:
                    return line
            if self.proc.poll() is not None:
                raise ConnectionError(
                    f"{self.label} Armor client exited {self.proc.returncode} waiting for {marker!r}"
                )
            self._read_available(min(0.1, deadline - time.monotonic()))
        raise TimeoutError(
            f"{self.label} missing expected marker {marker!r}; lines_seen={len(self.lines)}"
        )

    def require_session(self) -> None:
        self.wait_for(b"Verify return code: 0 (ok)", timeout=25)
        output = b"\n".join(self.lines)
        for required in (
            b"ECH       : accepted",
            f"Group     : {GROUP} (0x{GROUP_ID:04x})".encode("ascii"),
            b"ALPN      : irc",
        ):
            fail(required in output, f"{self.label} did not establish required ECH/hybrid/irc session")
        fail(b"Verify return code: 0 (ok)" in output,
             f"{self.label} did not verify its private SNI certificate")

    def register_nick(self, nick: bytes) -> None:
        start = len(self.lines)
        self.send(b"NICK " + nick)
        self.send(b"USER ech-reload 0 * :Onyx ECH reload smoke")
        self.wait_for(b" 001 ", start=start, timeout=20)

    def command(self, line: bytes, marker: bytes, timeout: float = 20) -> bytes:
        start = len(self.lines)
        self.send(line)
        return self.wait_for(marker, start=start, timeout=timeout)

    def ping(self, marker: bytes) -> None:
        response = self.command(b"PING :" + marker, b"PONG", timeout=10)
        fail(marker in response and b"PONG" in response,
             f"{self.label} did not answer its PING marker")

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                self.send(b"QUIT :ECH reload fixture cleanup")
            except (BrokenPipeError, OSError, RuntimeError):
                pass
            if self.proc.stdin is not None:
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None and not stream.closed:
                stream.close()


def check_session_report(report: dict, *, hello_retry_request: bool, expected_ech=True,
                         expected_issuer=SIGNATURE_ID) -> dict:
    cipher = report.get("cipher")
    pq.check(type(cipher) is dict and cipher.get("name") in pq.SUITES,
             "unexpected TLS 1.3 cipher in Onyx ECH reload session", repr(cipher))
    pq.check_session_json(
        report,
        "ed25519",
        cipher["name"],
        GROUP,
        GROUP_ID,
        alpn="irc",
        ech_accepted=expected_ech,
        hello_retry_request=hello_retry_request,
    )
    certificate = report.get("certificate")
    pq.check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [expected_issuer],
             "Onyx ECH reload session had the wrong certificate generation", repr(certificate))
    return report


def check_json_session(armor: Path, addr: str, issuer, config: Path, shares: str,
                       *, expected_ech=True, expected_issuer=SIGNATURE_ID) -> dict:
    args = ech.armor_ech_args(armor, addr, issuer, config, GROUP, shares)
    report = pq.run_json(*args, "-json")
    return check_session_report(report, hello_retry_request=shares == "0",
                                expected_ech=expected_ech, expected_issuer=expected_issuer)


def dot_args(armor: Path, resolver_port: int, resolver_ca: Path, origin_ca: Path,
             *, json_output: bool) -> tuple:
    import armor_ech_dot_interop as dot
    args = (
        armor, "s_client", "-connect", f"{PRIVATE_NAME}:443", "-CAfile", origin_ca,
        "-groups", GROUP, "-alpn", "irc",
        "-ech-dot", f"127.0.0.1:{resolver_port}",
        "-ech-resolver-name", dot.RESOLVER_NAME, "-ech-resolver-ca", resolver_ca,
        "-ech-service", "irc",
    )
    return (args + ("-json",)) if json_output else args


def dot_json_session(armor: Path, tls_port: int, resolver_cert, resolver_ca: Path,
                     raw: bytes, origin_ca: Path, label: str) -> dict:
    import armor_ech_dot_interop as dot
    with dot.DoTServer(*resolver_cert, raw, tls_port) as resolver:
        port = resolver.port
        report = pq.run_json(*dot_args(armor, port, resolver_ca, origin_ca, json_output=True))
    dot.check_dot_success(resolver, label=label)
    return check_session_report(report, hello_retry_request=False)


def dot_ech_refusal(armor: Path, tls_port: int, resolver_cert, resolver_ca: Path,
                    raw: bytes, origin_ca: Path, label: str,
                    private_values: tuple[str, ...]) -> None:
    import armor_ech_dot_interop as dot
    with dot.DoTServer(*resolver_cert, raw, tls_port) as resolver:
        port = resolver.port
        try:
            result = subprocess.run(
                dot_args(armor, port, resolver_ca, origin_ca, json_output=True),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=30, text=True)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{label}: DoT ECH client timed out") from None
    dot.check_dot_success(resolver, label=label)
    fail(result.returncode == 1, f"{label}: DoT ECH refusal exit was {result.returncode}, expected 1")
    fail(result.stdout == "", f"{label}: DoT ECH refusal wrote to stdout")
    try:
        report = json.loads(result.stderr)
    except json.JSONDecodeError:
        report = None
    fail(result.stderr.count("\n") == 1 and result.stderr.endswith("\n") and
         report == {"schema_version": 1, "status": "error", "stage": "handshake", "class": "ech"},
         f"{label}: DoT ECH refusal did not match the exact diagnostic contract")
    lowered = result.stderr.casefold()
    fail(not any(value.casefold() in lowered for value in private_values),
         f"{label}: DoT ECH refusal output exposed private material")


def capture_no_retry(args: tuple, label: str) -> None:
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30, text=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{label}: ECH client timed out while expecting no retry material") from None
    fail(result.returncode == 1, f"{label}: ECH client exit was {result.returncode}, expected 1")
    connect_positions = [index for index, arg in enumerate(args) if str(arg) == "-connect"]
    fail(len(connect_positions) == 1 and connect_positions[0] + 1 < len(args),
         f"{label}: no unique Armor -connect argument for strict output validation")
    address = str(args[connect_positions[0] + 1])
    rejection = "ECH       : rejected by server; aborted with ech_required (inner name not verified)"
    expected_stdout = (
        f"CONNECTED {address}\n"
        f"{rejection}\n"
        "retry_configs: (none)\n"
    )
    expected_stderr = "armor s_client: EchRejected\n"
    stdout_lines = result.stdout.splitlines()
    retry_lines = [line for line in stdout_lines if line.startswith("retry_configs:")]
    fail(len(stdout_lines) == 3 and stdout_lines[1] == rejection and
         len(retry_lines) == 1 and retry_lines[0] == "retry_configs: (none)" and
         result.stdout == expected_stdout and result.stderr == expected_stderr,
         f"{label}: Armor -brief output did not match the exact ECH rejection contract",
         f"stdout_lines={len(stdout_lines)}, stdout_bytes={len(result.stdout)}, "
         f"stderr_lines={len(result.stderr.splitlines())}, stderr_bytes={len(result.stderr)}")
    combined = result.stdout + result.stderr
    fail(PRIVATE_NAME.casefold() not in combined.casefold(),
         f"{label}: Armor -brief rejection output exposed the private SNI name")


def rehash(operator: ArmorInteractiveClient, proc: subprocess.Popen,
           expected_note: bytes, notice: bytes | None = None) -> None:
    start = len(operator.lines)
    operator.send(b"REHASH")
    if notice is not None:
        operator.wait_for(notice, start=start, timeout=20)
    reply = operator.wait_for(b" 382 ", start=start, timeout=30)
    fail(expected_note in reply, "REHASH returned the wrong TLS generation status")
    ensure_daemon_live(proc, "authenticated REHASH")


def assert_held_clients(clients: list[ArmorInteractiveClient], proc: subprocess.Popen,
                        listener_baseline: dict[int, int], ports: tuple[int, ...], label: str) -> None:
    ensure_daemon_live(proc, label)
    for index, client in enumerate(clients, start=1):
        client.ping(f"{label}-{index}".encode("ascii"))
        fail(client.proc.poll() is None, f"held Armor client {index} exited during {label}")
    observed = listener_endpoint_inodes(proc.pid, ports)
    fail(observed == listener_baseline,
         f"{label}: loopback listener endpoint mapping changed",
         f"before={listener_baseline}; after={observed}")


def authenticate_operator(owner: ArmorInteractiveClient, operator: ArmorInteractiveClient,
                          password: str) -> None:
    owner.register_nick(OWNER_NICK)
    owner.command(f"REGISTER {OP_ACCOUNT} * {password}".encode("ascii"), b"REGISTER SUCCESS", timeout=30)

    operator.command(b"CAP LS 302", b" LS ")
    operator.command(b"CAP REQ :sasl", b" ACK ")
    operator.command(b"AUTHENTICATE PLAIN", b"AUTHENTICATE +")
    payload = base64.b64encode(b"\0" + OP_ACCOUNT.encode("ascii") + b"\0" + password.encode("ascii"))
    operator.command(b"AUTHENTICATE " + payload, b" 903 ", timeout=30)
    start = len(operator.lines)
    operator.send(b"CAP END")
    operator.send(b"NICK " + OP_NICK)
    operator.send(b"USER ech-rehash 0 * :Onyx ECH reload operator")
    operator.wait_for(b" 381 ", start=start, timeout=20)


def check_config(binary: Path, config: Path, root: Path) -> None:
    result = subprocess.run([str(binary), "--check-config", str(config)], cwd=root,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30, text=True)
    fail(result.returncode == 0,
         f"Onyx Server --check-config rejected the initial fixture (exit={result.returncode})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--armor", type=Path, default=ROOT / "zig-out/bin/armor")
    parser.add_argument("--server", type=Path, default=ROOT / "zig-out/bin/onyx-server")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--with-dot", action="store_true",
                        help="also exercise authenticated DoT-sourced ECH lookups")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("this disposable reload fixture requires Linux /proc")
    armor = args.armor.resolve()
    binary = args.server.resolve()
    if not armor.is_file() or not os.access(armor, os.X_OK):
        parser.error(f"Armor binary not executable: {armor}")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error(f"Onyx Server binary not executable: {binary}")
    ssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    version = pq.run(ssl, "version").strip()
    pq.check(version.startswith("OpenSSL "), "could not identify the local OpenSSL certificate tool", version)
    print(version, flush=True)

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    termination: dict[str, int | None] = {"depth": 0, "pending": None}

    def handle_sigterm(signum, _frame) -> None:
        if termination["depth"]:
            termination["pending"] = signum
            return
        raise SystemExit(128 + signum)

    previous_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, handle_sigterm)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="armor-ech-reload-", dir=cache) as temporary:
            root = Path(temporary)
            private_dir = root / "private"
            private_dir.mkdir(mode=0o700)
            irc_port, tls_port = reserve_loopback_ports(2)
            password = secrets.token_urlsafe(24)

            old_generation = make_generation(ssl, root, "old")
            new_generation = make_generation(ssl, root, "new")
            old_config, old_key, old_raw = generated_ech(armor, root, "old", 31)
            new_config, new_key, new_raw = generated_ech(armor, root, "new", 32)
            unknown_config, _unknown_key, unknown_raw = generated_ech(armor, root, "unknown", 33)
            fail(len({ech.validate_single_ech_config_list(raw, name)
                      for raw, name in ((old_raw, "old"), (new_raw, "new"),
                                        (unknown_raw, "unknown"))}) == 3,
                 "generated old/new/unknown ECH IDs were not distinct")
            merged_old_new = merge_ech_config_lists(old_raw, new_raw)

            if args.with_dot:
                import armor_ech_dot_interop as dot
                resolver_dir = root / "resolver"
                resolver_dir.mkdir(mode=0o700)
                resolver_ca, resolver_cert, _wrong_name, _rogue = dot.make_resolver_fixture(
                    ssl, resolver_dir)
                trust_roots = (resolver_ca[0], old_generation["issuer"][0],
                               new_generation["issuer"][0])
                fail(len({path.read_bytes() for path in trust_roots}) == 3,
                     "resolver CA file matched an origin issuer")
                fail(len({pq.run(ssl, "x509", "-in", path, "-pubkey", "-noout")
                          for path in trust_roots}) == 3,
                     "resolver CA SPKI matched an origin issuer")

            node_secret = secrets.token_hex(32)
            cloak_secret = secrets.token_urlsafe(32)
            config = root / "server.toml"
            initial_text = config_text(root, irc_port, tls_port, old_generation,
                                       [(old_config, old_key)], node_secret, cloak_secret)
            atomic_write(config, initial_text)

            # First gate: validate the exact explicit TOML before starting the one child daemon.
            check_config(binary, config, root)
            log_path = root / "daemon.log"
            cleanup_errors: list[str] = []
            with ExitStack() as cleanup:
                log_file = manage_resource(
                    cleanup,
                    cleanup_errors,
                    "daemon log",
                    lambda: log_path.open("wb"),
                    close_resource,
                    termination,
                )
                server = manage_resource(
                    cleanup,
                    cleanup_errors,
                    "daemon",
                    lambda: subprocess.Popen(
                        [str(binary), str(config)],
                        cwd=root,
                        stdin=subprocess.DEVNULL,
                        stdout=log_file,
                        stderr=subprocess.STDOUT,
                    ),
                    reap_child_process,
                    termination,
                )
                port_pair = (irc_port, tls_port)
                try:
                    listeners = wait_listener_endpoint_inodes(server, port_pair)
                except Exception as exc:
                    raise RuntimeError(
                        f"initial listener startup failed ({type(exc).__name__}); child_exit={server.poll()}"
                    ) from exc
                addr = f"127.0.0.1:{tls_port}"

                # Both long-lived clients use the interactive Armor CLI without brief/JSON.
                owner = manage_resource(
                    cleanup,
                    cleanup_errors,
                    "owner Armor client",
                    lambda: ArmorInteractiveClient(
                        ech.armor_ech_args(armor, addr, old_generation["issuer"], old_config,
                                           GROUP, "1"),
                        "owner",
                    ),
                    close_client,
                    termination,
                )
                operator = manage_resource(
                    cleanup,
                    cleanup_errors,
                    "operator Armor client",
                    lambda: ArmorInteractiveClient(
                        ech.armor_ech_args(armor, addr, old_generation["issuer"], old_config,
                                           GROUP, "1"),
                        "operator",
                    ),
                    close_client,
                    termination,
                )
                owner.require_session()
                operator.require_session()
                # ECH/hybrid/ALPN are checked above on both held clients before account registration.
                authenticate_operator(owner, operator, password)
                held_clients = [owner, operator]
                assert_held_clients(held_clients, server, listeners, port_pair, "old-only-ready")

                if args.with_dot:
                    with dot.DoTServer(*resolver_cert, old_raw, tls_port) as held_resolver:
                        dot_client = manage_resource(
                            cleanup, cleanup_errors, "DoT Armor client",
                            lambda: ArmorInteractiveClient(
                                dot_args(armor, held_resolver.port, resolver_ca[0], old_generation["issuer"][0],
                                         json_output=False),
                                "dot"),
                            close_client, termination)
                        dot_client.require_session()
                        dot_client.register_nick(b"echreloaddot")
                        dot_client.ping(b"dot-ready")
                    dot.check_dot_success(held_resolver, label="held DoT client")
                    held_clients.append(dot_client)
                    assert_held_clients(held_clients, server, listeners, port_pair, "dot-client-ready")

                # Initial old-only acceptance is proven against the old generation's distinct CA.
                check_json_session(armor, addr, old_generation["issuer"], old_config, "1")
                print("PASS old-only ECH accepted with old CA, hybrid group and irc ALPN", flush=True)
                if args.with_dot:
                    dot_json_session(armor, tls_port, resolver_cert, resolver_ca[0], old_raw,
                                     old_generation["issuer"][0], "old-only DoT")
                    print("PASS old-only DoT-sourced ECH accepted with old CA", flush=True)

                overlap_text = config_text(
                    root,
                    irc_port,
                    tls_port,
                    old_generation,
                    [(old_config, old_key), (new_config, new_key)],
                    node_secret,
                    cloak_secret,
                )
                atomic_write(config, overlap_text)
                rehash(operator, server, b"TLS certificates reloaded")
                assert_held_clients(held_clients, server, listeners, port_pair, "overlap-rehash")
                for label, offered, shares in (
                    ("old-direct", old_config, "1"),
                    ("old-HRR", old_config, "0"),
                    ("new-direct", new_config, "1"),
                    ("new-HRR", new_config, "0"),
                ):
                    check_json_session(armor, addr, old_generation["issuer"], offered, shares)
                    print(f"PASS overlap {label} ECH accepted with old certificate generation", flush=True)
                if args.with_dot:
                    for label, raw in (("old", old_raw), ("new", new_raw)):
                        dot_json_session(armor, tls_port, resolver_cert, resolver_ca[0], raw,
                                         old_generation["issuer"][0], f"overlap {label} DoT")
                    print("PASS overlap DoT-sourced old and new ECH lists accepted with old certificate generation", flush=True)
                    assert_held_clients(held_clients, server, listeners, port_pair, "overlap-dot")

                retry_args = ech.armor_ech_args(armor, addr, old_generation["issuer"],
                                                unknown_config, GROUP, "1")
                returned_merged = ech.capture_ech_retry((*retry_args, "-brief"), merged_old_new,
                                                        "unknown config during overlap")
                fail(returned_merged == merged_old_new,
                     "overlap retry did not preserve exact old-then-new merged bytes")
                print("PASS overlap unknown ID 33 received exact old+new retry list", flush=True)

                # A new certificate generation paired with the wrong private key must fail as one TLS transaction.
                invalid_text = config_text(
                    root,
                    irc_port,
                    tls_port,
                    new_generation,
                    [(new_config, old_key)],
                    node_secret,
                    cloak_secret,
                )
                atomic_write(config, invalid_text)
                rehash(
                    operator,
                    server,
                    b"TLS certificates unchanged",
                    b"REHASH: TLS cert reload failed (BadEchConfig); keeping current certificates",
                )
                assert_held_clients(held_clients, server, listeners, port_pair, "invalid-candidate-rollback")
                check_json_session(armor, addr, old_generation["issuer"], old_config, "1")
                check_json_session(armor, addr, old_generation["issuer"], new_config, "1")
                still_merged = ech.capture_ech_retry(
                    (*ech.armor_ech_args(armor, addr, old_generation["issuer"], unknown_config,
                                         GROUP, "1"), "-brief"),
                    merged_old_new,
                    "unknown config after invalid TLS candidate",
                )
                fail(still_merged == merged_old_new,
                     "failed TLS candidate changed the live ECH retry generation")
                print("PASS invalid ECH key rolled back the whole TLS generation; old certificate and overlap keys stayed live", flush=True)
                if args.with_dot:
                    for label, raw in (("old", old_raw), ("new", new_raw)):
                        dot_json_session(armor, tls_port, resolver_cert, resolver_ca[0], raw,
                                         old_generation["issuer"][0], f"retained {label} DoT")
                    print("PASS invalid ECH candidate left DoT-sourced old and new lists accepted with old CA", flush=True)
                    assert_held_clients(held_clients, server, listeners, port_pair, "invalid-dot")

                new_only_text = config_text(
                    root,
                    irc_port,
                    tls_port,
                    new_generation,
                    [(new_config, new_key)],
                    node_secret,
                    cloak_secret,
                )
                atomic_write(config, new_only_text)
                rehash(operator, server, b"TLS certificates reloaded")
                assert_held_clients(held_clients, server, listeners, port_pair, "new-only-rehash")
                check_json_session(armor, addr, new_generation["issuer"], new_config, "1")
                retired_retry = ech.capture_ech_retry(
                    (*ech.armor_ech_args(armor, addr, new_generation["issuer"], old_config,
                                         GROUP, "1"), "-brief"),
                    new_raw,
                    "retired old ID after new-only REHASH",
                )
                retired_config = root / "peer-retired-id-retry.ech"
                retired_config.write_bytes(retired_retry)
                os.chmod(retired_config, 0o600)
                check_json_session(armor, addr, new_generation["issuer"], retired_config, "1")
                print("PASS new-only ECH accepts ID 32; retired ID 31 returns exact replacement used by one fresh session", flush=True)
                if args.with_dot:
                    for label, raw in (("stale", old_raw), ("new", new_raw)):
                        dot_json_session(armor, tls_port, resolver_cert, resolver_ca[0], raw,
                                         new_generation["issuer"][0], f"new-only {label} DoT")
                    print("PASS new-only stale and new DoT-sourced ECH lists accepted with new CA", flush=True)
                    assert_held_clients(held_clients, server, listeners, port_pair, "new-only-dot")

                no_key_text = config_text(
                    root,
                    irc_port,
                    tls_port,
                    new_generation,
                    [],
                    node_secret,
                    cloak_secret,
                )
                atomic_write(config, no_key_text)
                rehash(operator, server, b"TLS certificates reloaded")
                assert_held_clients(held_clients, server, listeners, port_pair, "no-key-rehash")
                cover_args = (
                    armor,
                    "s_client",
                    "-connect",
                    addr,
                    "-servername",
                    PUBLIC_NAME,
                    "-name",
                    PUBLIC_NAME,
                    "-CAfile",
                    new_generation["issuer"][0],
                    "-groups",
                    GROUP,
                    "-alpn",
                    "irc",
                    "-json",
                )
                cover_report = pq.run_json(*cover_args)
                cipher = cover_report.get("cipher")
                pq.check(type(cipher) is dict and cipher.get("name") in pq.SUITES,
                         "no-key stage did not retain TLS 1.3", repr(cipher))
                pq.check_session_json(cover_report, "ed25519", cipher["name"], GROUP, GROUP_ID,
                                      alpn="irc", ech_accepted=None, hello_retry_request=False)
                certificate = cover_report.get("certificate")
                pq.check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [SIGNATURE_ID],
                         "no-key stage did not retain the new default cover certificate", repr(certificate))
                no_key_args = ech.armor_ech_args(armor, addr, new_generation["issuer"],
                                                 new_config, GROUP, "1")
                capture_no_retry((*no_key_args, "-brief"), "ECH offer after no-key REHASH")
                print("PASS no-key stage retained new-generation TLS but offered no ECH retry config", flush=True)
                if args.with_dot:
                    dot_ech_refusal(armor, tls_port, resolver_cert, resolver_ca[0], new_raw,
                                    new_generation["issuer"][0], "no-key DoT refusal",
                                    (PRIVATE_NAME, dot.RESOLVER_NAME, str(root), new_raw.hex()))
                    print("PASS no-key DoT-sourced ECH refused with one exact privacy-safe JSON diagnostic", flush=True)
                    assert_held_clients(held_clients, server, listeners, port_pair, "no-key-dot")

                assert_held_clients(held_clients, server, listeners, port_pair, "complete")
                print("PASS live daemon stayed up and both loopback listener endpoints stayed stable", flush=True)
            if cleanup_errors:
                raise RuntimeError("resource cleanup issues: " + ",".join(cleanup_errors))
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        os.umask(old_umask)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Onyx Server ECH reload interop: {exc}")
