#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local two-node mesh JOIN visibility and message-delivery acceptance.

Runs two isolated loopback Onyx Server processes with test mesh identities,
disposable credentials for verified hybrid-only TLS 1.3 client listeners,
and a secured Mooring link. The membership receipt shows how the sender
saw the recipient, then how the recipient saw the sender, before sending.
Only the visible control asks for NAMES before the first message.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import mesh_chat_smoke as chat
import windows_mesh_smoke as mesh


HOST = "127.0.0.1"
LINK_TIMEOUT = 30.0
WELCOME_TIMEOUT = 12.0
RECEIPT_TIMEOUT = 6.0
DUPLICATE_WINDOW = 0.4
METRIC_TIMEOUT = 15.0
SECURED_MARKER = b"mesh S2S established (secured)"
GROUP_METRIC = re.compile(
    r'^onyx_tls_handshake_group_total\{group="([a-z0-9]+)"\}\s+([0-9.]+)$'
)
EXPECTED_GROUPS = {"x25519mlkem768", "x25519", "secp256r1", "other"}


class HarnessError(Exception):
    """A safe-to-report harness failure code, without process output."""


@dataclass(frozen=True)
class ReceivedMessage:
    nick: str
    channel: str
    text: str
    observed: float


class JoinClient(chat.IrcClient):
    """Reuse the chat smoke IRC parser while retaining exact delivery facts."""

    def __init__(self, *args: object, ca_file: Path, channel: str, **kwargs: object):
        super().__init__(*args, **kwargs)
        self.ca_file = ca_file
        self.channel = channel.casefold()
        self.tls_version: str | None = None
        self.visible_members: dict[str, set[str]] = {}
        self.messages: list[ReceivedMessage] = []
        self.protocol_error = False

    def connect(self, timeout: float = 8.0) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=timeout)
        raw.settimeout(timeout)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(self.ca_file))
        try:
            self.sock = context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        self.tls_version = self.sock.version()
        if self.tls_version != "TLSv1.3":
            self.close()
            raise OSError("TLS version mismatch")
        self._send("CAP LS 302")
        self._send(f"NICK {self.nick}")
        self._send(f"USER {self.nick} 0 * :armor mesh join acceptance")

    def _handle(self, line: str) -> None:
        work = line.partition(" ")[2] if line.startswith("@") else line
        parts = work.split()
        if len(parts) >= 2 and parts[1].isdigit():
            code = parts[1]
            if code.startswith(("4", "5")) and code not in {"433", "436"}:
                self.protocol_error = True
                if self.last_err is None:
                    self.last_err = "irc_numeric_error"

        if len(parts) >= 3 and parts[1] == "JOIN":
            prefix = parts[0][1:] if parts[0].startswith(":") else parts[0]
            nick = prefix.split("!", 1)[0]
            target = parts[2].lstrip(":").casefold()
            if target == self.channel and nick:
                self._record_visibility(nick, "JOIN")

        if len(parts) >= 6 and parts[1] == "353":
            if parts[4].casefold() == self.channel:
                trailing = work.partition(" :")[2]
                for item in trailing.split():
                    # Onyx advertises PREFIX=(YQqov)*!.@+. Strip status
                    # before splitting an optional nick!user@host token.
                    nick = item.lstrip("*!.@+").split("!", 1)[0]
                    if nick:
                        self._record_visibility(nick, "353")

        if len(parts) >= 4 and parts[1] == "PRIVMSG":
            prefix = parts[0][1:] if parts[0].startswith(":") else parts[0]
            nick = prefix.split("!", 1)[0]
            target = parts[2].lstrip(":")
            text = work.partition(" :")[2]
            self.messages.append(ReceivedMessage(nick.casefold(), target.casefold(), text, time.monotonic()))

        super()._handle(line)

    def _record_visibility(self, nick: str, source: str) -> None:
        self.visible_members.setdefault(nick.casefold(), set()).add(source)

    def membership_source(self, nick: str) -> str:
        sources = self.visible_members.get(nick.casefold(), set())
        if not sources:
            return "none"
        return "+".join(source for source in ("JOIN", "353") if source in sources)


def _toml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def make_config(
    index: int,
    irc_port: int,
    tls_port: int,
    s2s_port: int,
    metrics_port: int,
    peer_s2s_port: int,
    cert_file: Path,
    key_file: Path,
    profile: str,
) -> str:
    config = mesh.node_config(
        index, irc_port, s2s_port, metrics_port, peer_s2s_port, tls=tls_port,
        account_services=True, relay_v2=profile == "active",
    )
    # Trim the standard A-B-C template to the two participants.
    config = config.replace(f', "{mesh.IDENTITIES[2][1]}"', "")
    config = config.replace("Windows mesh smoke", "Armor local mesh join")
    config = config.replace("windows-mesh-smoke", "armor-local-mesh-join")
    tls_default = (
        f'[tls]\nenabled = true\nport = {tls_port}\ndns_name = "localhost"\n'
    )
    tls_secure = (
        "[tls]\n"
        "enabled = true\n"
        f"port = {tls_port}\n"
        'dns_name = "localhost"\n'
        f"cert_path = {_toml_string(cert_file.as_posix())}\n"
        f"key_path = {_toml_string(key_file.as_posix())}\n"
        "require_hybrid_kex = true\n"
        'groups = ["x25519mlkem768"]\n'
        "enable_tls12 = false\n"
        "enable_resumption = false\n"
        "strict_alpn = true\n"
    )
    if tls_default not in config:
        raise HarnessError("tls_config_template")
    config = config.replace(tls_default, tls_secure, 1)
    return "[limits]\nnum_shards = 1\n" + config


def run_openssl(work: Path, args: list[str]) -> None:
    try:
        result = subprocess.run(
            ["openssl", *args],
            cwd=work,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HarnessError("certificate_generation") from exc
    if result.returncode != 0:
        raise HarnessError("certificate_generation")


def issue_certificates(root: Path) -> tuple[Path, list[tuple[Path, Path]]]:
    ca = root / "ca.pem"
    ca_key = root / "ca.key"
    run_openssl(
        root,
        [
            "req", "-new", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca), "-days", "2",
            "-subj", "/CN=Onyx disposable local mesh CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
    )
    extensions = root / "leaf.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="ascii",
    )
    identities: list[tuple[Path, Path]] = []
    for index in range(2):
        node = root / f"node-{index + 1}"
        node.mkdir(mode=0o700)
        cert = node / "server.pem"
        key = node / "server.key"
        csr = node / "server.csr"
        run_openssl(
            root,
            [
                "req", "-new", "-newkey", "ed25519", "-nodes",
                "-keyout", str(key), "-out", str(csr),
                "-subj", "/CN=127.0.0.1",
            ],
        )
        run_openssl(
            root,
            [
                "x509", "-req", "-in", str(csr), "-CA", str(ca),
                "-CAkey", str(ca_key), "-CAcreateserial", "-days", "2",
                "-extfile", str(extensions), "-out", str(cert),
            ],
        )
        for private_file in (key,):
            os.chmod(private_file, 0o600)
        identities.append((cert, key))
    os.chmod(ca_key, 0o600)
    return ca, identities


def preflight(binary: Path, configs: list[Path], directories: list[Path]) -> None:
    for config, directory in zip(configs, directories):
        try:
            result = subprocess.run(
                [str(binary), "--check-config", str(config)],
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=12,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HarnessError("config_preflight") from exc
        if result.returncode != 0:
            raise HarnessError("config_preflight")


def full_handshake_groups(port: int) -> dict[str, int]:
    url = f"http://{HOST}:{port}/metrics"
    with urllib.request.urlopen(url, timeout=1.5) as response:
        if response.status != 200:
            raise OSError("metrics status")
        body = response.read(2 * 1024 * 1024).decode("utf-8", "replace")
    parsed: dict[str, int] = {}
    for line in body.splitlines():
        match = GROUP_METRIC.fullmatch(line)
        if match:
            parsed[match.group(1)] = int(float(match.group(2)))
    return parsed


def healthy_links(processes: list[subprocess.Popen[bytes]], metric_ports: list[int]) -> bool:
    for process in processes:
        if process.poll() is not None:
            raise HarnessError("daemon_exit")
    try:
        rows = [mesh.gauges(port) for port in metric_ports]
    except (OSError, urllib.error.URLError, TimeoutError, ValueError):
        return False
    return all(
        row.get("onyx_s2s_links_active") == 1
        and row.get("onyx_s2s_tcp_active") == 1
        and row.get("onyx_mesh_peers_up") == 1
        and row.get("onyx_mesh_partitioned") == 0
        for row in rows
    )


def secured_logs_present(log_paths: list[Path]) -> bool:
    try:
        return all(SECURED_MARKER in path.read_bytes() for path in log_paths)
    except OSError:
        return False


def wait_for_links(
    processes: list[subprocess.Popen[bytes]], metric_ports: list[int], log_paths: list[Path]
) -> None:
    deadline = time.monotonic() + LINK_TIMEOUT
    while time.monotonic() < deadline:
        if healthy_links(processes, metric_ports) and secured_logs_present(log_paths):
            return
        time.sleep(0.1)
    raise HarnessError("secured_link_timeout")


def client_visibility_complete(clients: list[JoinClient]) -> bool:
    return all(
        clients[1 - index].nick.casefold() in client.visible_members
        for index, client in enumerate(clients)
    )


def request_visibility(clients: list[JoinClient], deadline: float) -> tuple[bool, str]:
    # A NAMES reply can describe the roster before an in-flight JOIN. Only
    # repeat the query for the side that still lacks positive membership.
    while time.monotonic() < deadline:
        if any(client.last_err for client in clients):
            return False, "error"
        if client_visibility_complete(clients):
            return True, "ok"
        for index, receiver in enumerate(clients):
            if clients[1 - index].nick.casefold() not in receiver.visible_members:
                receiver._send(f"NAMES {chat.CHANNEL}")
        if chat.wait_until(clients, lambda: client_visibility_complete(clients),
                           min(deadline, time.monotonic() + 0.5)):
            return True, "ok"
    return False, "timeout"


def matching_messages(receiver: JoinClient, nick: str, channel: str, text: str,
                      *, by: float | None = None) -> int:
    return sum(
        item.nick == nick.casefold()
        and item.channel == channel.casefold()
        and item.text == text
        and (by is None or item.observed <= by)
        for item in receiver.messages
    )


def same_text_wrong_route(receiver: JoinClient, nick: str, channel: str, text: str) -> bool:
    return any(
        item.text == text
        and (item.nick != nick.casefold() or item.channel != channel.casefold())
        for item in receiver.messages
    )


def emit_receipt(
    trial: int,
    order: str,
    direction: str,
    membership: str,
    sent: bool,
    receipt: str,
    copies: int,
) -> None:
    print(
        f"trial={trial} order={order} direction={direction} membership={membership} "
        f"sent={'yes' if sent else 'no'} receipt={receipt} copies={copies}"
    )


def blocked_receipts(trial: int, order: str, reason: str) -> int:
    first = (trial - 1) % 2
    directions = ("B>A", "A>B") if first else ("A>B", "B>A")
    for direction in directions:
        emit_receipt(trial, order, direction, "unavailable", False, reason, 0)
    return 2


def run_trial(
    trial: int,
    order: str,
    clients: list[JoinClient],
) -> int:
    failures = 0
    if not all(client.server_name is not None and client.joined for client in clients):
        return blocked_receipts(trial, order, "error")
    if clients[0].server_name == clients[1].server_name:
        return blocked_receipts(trial, order, "error")

    visibility_status = "ok"
    if order == "visible":
        visible, visibility_status = request_visibility(
            clients,
            time.monotonic() + WELCOME_TIMEOUT,
        )
        if not visible:
            return blocked_receipts(trial, order, visibility_status)

    first = (trial - 1) % 2
    send_order = (first, 1 - first)
    channel = chat.CHANNEL
    trial_token = secrets.token_hex(6)
    for sender_index in send_order:
        receiver_index = 1 - sender_index
        sender = clients[sender_index]
        receiver = clients[receiver_index]
        source = "A" if sender_index == 0 else "B"
        target = "A" if receiver_index == 0 else "B"
        direction = f"{source}>{target}"
        # Both observations are client-visible evidence only. Neither
        # establishes when an S2S frame reached the remote roster.
        membership = (f"{sender.membership_source(receiver.nick)}/"
                      f"{receiver.membership_source(sender.nick)}")
        text = f"armj-{trial_token}-{trial}-{source.lower()}"
        try:
            sender.send_privmsg(text)
        except (OSError, ssl.SSLError):
            emit_receipt(trial, order, direction, membership, False, "error", 0)
            failures += 1
            continue

        receive_deadline = time.monotonic() + RECEIPT_TIMEOUT
        try:
            chat.wait_until(
                clients,
                lambda: matching_messages(receiver, sender.nick, channel, text) > 0,
                receive_deadline,
            )
            chat.wait_until(clients, lambda: False, time.monotonic() + DUPLICATE_WINDOW)
        except OSError:
            copies = matching_messages(receiver, sender.nick, channel, text)
            emit_receipt(trial, order, direction, membership, True, "error", copies)
            failures += 1
            continue
        got_in_time = matching_messages(receiver, sender.nick, channel, text, by=receive_deadline)
        copies = matching_messages(receiver, sender.nick, channel, text)
        wrong_route = same_text_wrong_route(receiver, sender.nick, channel, text)
        if copies > 1:
            receipt = "duplicate"
        elif wrong_route:
            receipt = "error"
        elif any(client.last_err for client in clients):
            receipt = "error"
        elif copies == 1 and got_in_time:
            receipt = "ok"
        elif copies == 1:
            receipt = "late"
        else:
            receipt = "timeout"
        emit_receipt(trial, order, direction, membership, True, receipt, copies)
        if receipt != "ok":
            failures += 1
    return failures


def wait_for_hybrid_counts(metric_ports: list[int], trials: int) -> tuple[bool, list[dict[str, int]]]:
    expected = [dict.fromkeys(EXPECTED_GROUPS, 0) for _ in metric_ports]
    for row in expected:
        row["x25519mlkem768"] = trials
    deadline = time.monotonic() + METRIC_TIMEOUT
    latest: list[dict[str, int]] = []
    while time.monotonic() < deadline:
        try:
            latest = [full_handshake_groups(port) for port in metric_ports]
        except (OSError, urllib.error.URLError, TimeoutError, ValueError):
            time.sleep(0.1)
            continue
        if latest == expected:
            return True, latest
        if any(row.get(group, 0) > trials for row in latest for group in EXPECTED_GROUPS):
            return False, latest
        time.sleep(0.1)
    return False, latest


def create_fixture(root: Path, profile: str) -> tuple[list[Path], list[Path], list[int], list[int], list[int], Path]:
    ca_file, identities = issue_certificates(root)
    ports = mesh.reserve_ports(8)
    irc_ports = ports[0:2]
    tls_ports = ports[2:4]
    s2s_ports = ports[4:6]
    metric_ports = ports[6:8]
    directories = [root / "node-1", root / "node-2"]
    for directory in directories:
        directory.mkdir(exist_ok=True)
        (directory / "accounts-private").mkdir(mode=0o700, exist_ok=True)
    configs: list[Path] = []
    for index, directory in enumerate(directories):
        cert, key = identities[index]
        config = directory / "node.toml"
        config.write_text(
            make_config(
                index,
                irc_ports[index],
                tls_ports[index],
                s2s_ports[index],
                metric_ports[index],
                s2s_ports[1],
                cert,
                key,
                profile,
            ),
            encoding="utf-8",
        )
        os.chmod(config, 0o600)
        configs.append(config)
    return configs, directories, irc_ports, tls_ports, metric_ports, ca_file


def run(binary: Path, profile: str, order: str, trials: int) -> int:
    failures = 0
    cache = Path(__file__).resolve().parents[1] / ".zig-cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="armor-mesh-join-", dir=cache) as temporary:
        root = Path(temporary)
        configs, directories, irc_ports, tls_ports, metric_ports, ca_file = create_fixture(root, profile)
        preflight(binary, configs, directories)
        processes: list[subprocess.Popen[bytes]] = []
        log_paths = [directory / "daemon.log" for directory in directories]
        log_streams = []
        by_index: dict[int, subprocess.Popen[bytes]] = {}
        cleanup_ok = True
        try:
            # Start the passive peer first so A's first dial can complete.
            for index in (1, 0):
                stream = log_paths[index].open("wb")
                log_streams.append(stream)
                try:
                    process = subprocess.Popen(
                        [str(binary), str(configs[index])],
                        cwd=directories[index],
                        stdin=subprocess.DEVNULL,
                        stdout=stream,
                        stderr=subprocess.STDOUT,
                    )
                except OSError as exc:
                    raise HarnessError("daemon_start") from exc
                processes.append(process)
                by_index[index] = process
                if index == 1:
                    deadline = time.monotonic() + WELCOME_TIMEOUT
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise HarnessError("daemon_start")
                        try:
                            if "onyx_s2s_links_active" in mesh.gauges(metric_ports[index]):
                                break
                        except (OSError, urllib.error.URLError, TimeoutError, ValueError):
                            pass
                        time.sleep(0.1)
                    else:
                        raise HarnessError("metrics_ready_timeout")

            ordered_processes = [by_index[0], by_index[1]]
            wait_for_links(ordered_processes, metric_ports, log_paths)
            print("PASS: two isolated nodes report active peers, zero partitions, and secured S2S")

            for trial in range(trials):
                channel = f"#armorj{secrets.token_hex(4)}{trial:x}"
                chat.CHANNEL = channel
                clients = [
                    JoinClient(
                        f"node-{label}",
                        HOST,
                        tls_ports[index],
                        use_tls=True,
                        nick=f"aj{secrets.token_hex(4)}{label.lower()}",
                        sasl_user="",
                        sasl_pass="",
                        use_sasl=False,
                        ca_file=ca_file,
                        channel=channel,
                    )
                    for index, label in enumerate(("A", "B"))
                ]
                trial_order = order
                try:
                    try:
                        clients[0].connect()
                        clients[1].connect()
                    except (OSError, ssl.SSLError, TimeoutError):
                        failures += blocked_receipts(trial + 1, trial_order, "error")
                        continue
                    ready = chat.wait_until(
                        clients,
                        lambda: all(client.server_name is not None and client.joined for client in clients),
                        time.monotonic() + WELCOME_TIMEOUT,
                    )
                    if not ready:
                        reason = "error" if any(client.last_err or client.protocol_error for client in clients) else "timeout"
                        failures += blocked_receipts(trial + 1, trial_order, reason)
                        continue
                    if clients[0].server_name == clients[1].server_name:
                        failures += blocked_receipts(trial + 1, trial_order, "error")
                        continue
                    if any(client.tls_version != "TLSv1.3" for client in clients):
                        failures += blocked_receipts(trial + 1, trial_order, "error")
                        continue
                    failures += run_trial(trial + 1, trial_order, clients)
                except (OSError, ssl.SSLError, TimeoutError):
                    failures += blocked_receipts(trial + 1, trial_order, "error")
                finally:
                    for client in clients:
                        client.close()

            if not healthy_links(ordered_processes, metric_ports):
                print("FAIL: mesh_metrics=unhealthy")
                failures += 1
            tls_ok, counts = wait_for_hybrid_counts(metric_ports, trials)
            if tls_ok:
                print(f"PASS: verified hybrid TLS 1.3 full handshakes per node={trials}")
            else:
                observed = [row.get("x25519mlkem768", 0) for row in counts]
                print(f"FAIL: verified hybrid TLS 1.3 full handshakes expected={trials} observed={observed}")
                failures += 1
            if not secured_logs_present(log_paths):
                print("FAIL: secured_s2s_marker=missing")
                failures += 1
            for process in ordered_processes:
                if process.poll() is not None:
                    print("FAIL: daemon_lifecycle=exited")
                    failures += 1
                    break
        finally:
            mesh.stop(processes)
            cleanup_ok = all(process.poll() is not None for process in processes)
            for stream in log_streams:
                stream.close()
        if not cleanup_ok:
            print("FAIL: worker_cleanup=failed")
            failures += 1
    if failures:
        print(f"FAIL: local mesh JOIN acceptance failures={failures}")
        return 1
    print(f"ALL CHECKS PASSED: profile={profile} order={order} trials={trials}")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True, help="Onyx Server executable")
    parser.add_argument("--profile", choices=("compat", "active"), default="compat")
    parser.add_argument("--order", choices=("immediate", "visible"), default="immediate")
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args(argv)
    if not args.server.is_file():
        parser.error("server executable not found")
    if args.trials < 1 or args.trials > 30:
        parser.error("--trials must be between 1 and 30")
    args.server = args.server.resolve()
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    os.umask(0o077)
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = HOST
    try:
        return run(args.server, args.profile, args.order, args.trials)
    except HarnessError as exc:
        print(f"FAIL: setup={exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        # Keep temporary paths, subprocess output, and process logs private.
        print(f"FAIL: harness_error={type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
