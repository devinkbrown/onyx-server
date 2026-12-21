#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accept ML-DSA certificate replacement while sibling IRC attachments stay live.

The fixture starts one isolated loopback daemon, gives two temporary ML-DSA-65
client certificates to one ordinary account, and checks that removing A while
adding B leaves both already attached clients connected and receiving messages.
It does not inspect session tokens, issue SESSION commands, or touch a live node.

    ulimit -s unlimited
    OPENSSL_CONF=/dev/null python3 -B tools/armor_cert_replace_attach.py \
      --server ../v11-pre3/bin/onyx-server --openssl "$(command -v openssl)"

Generated keys, certificates, config, daemon log, and account WAL stay inside a
mode-0700 temporary directory below the staged mirror's .zig-cache and are
removed on exit. The fixture prints only a pass/fail summary.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import itertools
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import armor_daemon_recovery as recovery  # noqa: E402
import armor_pq_interop as pq  # noqa: E402


require = recovery.require
TIMEOUT = recovery.IRC_TIMEOUT_S
AUTH_TIMEOUT = 60.0
TAGS = itertools.count(1)
FAIL_RX = re.compile(rb"^(?::\S+ )?FAIL ")
CERTLIST_RX = re.compile(rb"^:\S+ NOTICE \S+ :CERTLIST ([0-9a-f]{64})$")
PEERS: list["Peer"] = []


class Trace(recovery.TlsTrace):
    """Record the requested client certificate and chosen proof schemes."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[tuple[str, int, int | None]] = []

    def callback(self, connection, direction, version, content_type, message_type, data):
        super().callback(connection, direction, version, content_type, message_type, data)
        try:
            if int(content_type) == 22 and int(message_type) in (13, 15):
                scheme = int.from_bytes(bytes(data)[4:6], "big") if int(message_type) == 15 else None
                self.messages.append((direction, int(message_type), scheme))
        except BaseException as exc:
            self.errors.append(type(exc).__name__)


class Peer:
    def __init__(self, stack: contextlib.ExitStack, label: str, port: int,
                 trust: Path, identity: tuple[Path, Path] | None = None) -> None:
        self.label = label
        self.seen: list[bytes] = []
        self.trace = Trace()
        self.nick: str | None = None
        context = recovery.make_client_context(trust, self.trace)
        if identity is not None:
            context.load_cert_chain(*map(str, identity))
        raw = socket.create_connection((recovery.HOST, port), timeout=recovery.TLS_TIMEOUT_S)
        stack.callback(raw.close)
        self.sock = context.wrap_socket(raw, server_hostname=recovery.TLS_NAME)
        stack.callback(self.sock.close)
        self.reader = recovery.IrcReader(self.sock)
        self.check_tls(identity is not None)
        PEERS.append(self)

    def check_tls(self, with_cert: bool) -> None:
        require = recovery.require
        require(self.sock.version() == "TLSv1.3", f"{self.label}: not TLS 1.3")
        require(self.sock.selected_alpn_protocol() == "irc", f"{self.label}: ALPN is not irc")
        require(len(self.trace.server_hellos) == 1 and self.trace.hrr_count == 0,
                f"{self.label}: unexpected ServerHello count")
        require(self.trace.server_hellos[0]["group_id"] == recovery.GROUP_ID,
                f"{self.label}: key_share is not X25519MLKEM768")
        require(not self.trace.errors, f"{self.label}: TLS callback failed")
        require(("read", 13, None) in self.trace.messages, f"{self.label}: no CertificateRequest")
        require(("read", 15, recovery.ED25519_SIGNATURE_ID) in self.trace.messages,
                f"{self.label}: server did not sign with Ed25519")
        client_proofs = [message for message in self.trace.messages if message[:2] == ("write", 15)]
        expected = [("write", 15, recovery.MLDSA65_SIGNATURE_ID)] if with_cert else []
        require(client_proofs == expected, f"{self.label}: unexpected client CertificateVerify")

    def send(self, command: str) -> None:
        self.sock.sendall(command.encode("ascii") + b"\r\n")

    def read(self, deadline: float) -> bytes:
        line = self.reader.line(deadline)
        self.seen.append(line)
        if line.startswith(b"PING "):
            self.sock.sendall(b"PONG " + line[5:] + b"\r\n")
        return line

    def until(self, predicate, what: str, timeout: float = TIMEOUT) -> list[bytes]:
        deadline = time.monotonic() + timeout
        lines: list[bytes] = []
        while True:
            try:
                line = self.read(deadline)
            except (TimeoutError, OSError, recovery.RecoveryFailure):
                raise recovery.RecoveryFailure(
                    f"{self.label}: timed out or closed waiting for {what}"
                ) from None
            lines.append(line)
            if predicate(line):
                return lines

    def expect(self, pattern: bytes, what: str, timeout: float = TIMEOUT) -> list[bytes]:
        expression = re.compile(pattern)
        return self.until(lambda line: expression.search(line), what, timeout)

    def barrier(self, timeout: float = TIMEOUT) -> list[bytes]:
        tag = f"step-{next(TAGS)}".encode("ascii")
        self.send(f"PING :{tag.decode('ascii')}")
        lines = self.until(
            lambda line: b"PONG" in line and line.split(b" ")[-1].lstrip(b":") == tag,
            "PONG",
            timeout,
        )
        return lines[:-1]

    def run(self, command: str, timeout: float = TIMEOUT) -> list[bytes]:
        self.send(command)
        lines = self.barrier(timeout)
        recovery.require(not any(FAIL_RX.match(line) for line in lines),
                         f"{self.label}: {command.split()[0]} was refused")
        return lines

    def register(self, nick: str, sasl_account: str | None = None,
                 sasl_fails: bool = False) -> None:
        self.nick = nick
        self.send("CAP LS 302")
        self.expect(rb"^:\S+ CAP \S+ LS\b", "CAP LS")
        self.send("CAP REQ :sasl standard-replies")
        acknowledged: set[bytes] = set()
        while not {b"sasl", b"standard-replies"} <= acknowledged:
            line = self.expect(rb"^:\S+ CAP \S+ ACK :", "CAP ACK")[-1]
            acknowledged |= set(re.findall(rb"[a-z0-9-]+", line.split(b" :", 1)[1]))
        if sasl_account is not None or sasl_fails:
            self.send("AUTHENTICATE EXTERNAL")
            self.expect(rb"^(?::\S+ )?AUTHENTICATE \+$", "SASL challenge")
            self.send("AUTHENTICATE +")
            if sasl_fails:
                self.expect(rb"^:\S+ 904 \S+ :", "SASL 904", AUTH_TIMEOUT)
            else:
                account = re.escape(sasl_account.encode("ascii"))
                self.expect(rb"^:\S+ 900 \S+ [^\r\n]*" + account, "SASL 900", AUTH_TIMEOUT)
                self.expect(rb"^:\S+ 903 \S+ :", "SASL 903", AUTH_TIMEOUT)
        self.send("CAP END")
        self.send(f"NICK {nick}")
        self.send("USER cert 0 * :cert replace attach")
        self.expect(rb"^:\S+ 001 ", "welcome")

    def quit(self) -> None:
        try:
            self.send("QUIT :done")
        except OSError:
            pass


def found(lines: list[bytes], pattern: bytes) -> bool:
    expression = re.compile(pattern, re.I)
    return any(expression.search(line) for line in lines)


def certlist(peer: Peer) -> list[str]:
    lines = peer.run("CERTLIST")
    return sorted(match.group(1).decode("ascii") for line in lines
                  if (match := CERTLIST_RX.match(line)) is not None)


def make_dir(path: Path) -> Path:
    path.mkdir(mode=0o700)
    return path


def verify_numbered_events(markers: list[str], guest_nick: str,
                           attached: tuple[Peer, Peer]) -> None:
    for marker in markers:
        copies = [[line for line in peer.seen if marker.encode("ascii") in line]
                  for peer in attached]
        recovery.require(all(len(lines) == 1 for lines in copies),
                         f"event {marker[:4]} was not seen exactly once on both attachments")
        recovery.require(copies[0] == copies[1],
                         f"event {marker[:4]} differed between attached clients")
        line = copies[0][0]
        recovery.require(
            line.startswith(b":" + guest_nick.encode("ascii") + b"!")
            and line.endswith(b" PRIVMSG #r :" + marker.encode("ascii")),
            f"event {marker[:4]} had the wrong sender or channel",
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True)
    parser.add_argument("--openssl", required=True)
    args = parser.parse_args()

    openssl = recovery.resolve_executable(args.openssl)
    binary = Path(recovery.resolve_executable(args.server))
    recovery.check_certificate_tool(pq.run(openssl, "version").strip())

    base = ROOT / ".zig-cache"
    base.mkdir(parents=True, exist_ok=True)
    with contextlib.ExitStack() as stack:
        root = Path(tempfile.mkdtemp(prefix="armor-cert-attach-", dir=base))
        stack.callback(shutil.rmtree, root, ignore_errors=True)
        os.chmod(root, 0o700)
        recovery.require(stat.S_IMODE(root.stat().st_mode) == 0o700,
                         "fixture directory is not mode 0700")

        server_issuer = pq.authority(openssl, make_dir(root / "server-ca"), "ED25519")
        server_leaf = recovery.make_leaf(
            openssl,
            make_dir(root / "server"),
            "server-A",
            server_issuer,
            "ED25519",
            recovery.CERT_A_DAYS,
            recovery.ED25519_SIGNATURE_ID,
        )
        client_issuer = pq.authority(openssl, make_dir(root / "client-ca"), "ML-DSA-65")
        cert_a = pq.leaf(openssl, make_dir(root / "client-A"), "ML-DSA-65", client_issuer, client=True)
        cert_b = pq.leaf(openssl, make_dir(root / "client-B"), "ML-DSA-65", client_issuer, client=True)
        for certificate, key in (cert_a, cert_b):
            os.chmod(certificate, 0o600)
            os.chmod(key, 0o600)
        fp_a = hashlib.sha256(recovery.pem_der(cert_a[0])).hexdigest()
        fp_b = hashlib.sha256(recovery.pem_der(cert_b[0])).hexdigest()
        recovery.require(fp_a != fp_b, "client certificates are not distinct")

        ports = recovery.lifecycle.reserve_loopback_ports(3)
        node = recovery.start_node(
            stack, binary, root, 1, ports, server_leaf, request_mldsa=True,
        )
        trust = server_leaf.issuer_cert
        tls_port = node.tls_port

        account = "cert" + secrets.token_hex(5)
        password = secrets.token_urlsafe(19)
        guest_nick = "g" + secrets.token_hex(4)
        attaching_nick = "b" + secrets.token_hex(4)
        account_bytes = account.encode("ascii")
        markers: list[str] = []

        def event(number: int, guest: Peer, attached: tuple[Peer, Peer]) -> None:
            marker = f"evt{number}-{secrets.token_hex(4)}"
            markers.append(marker)
            guest.send(f"PRIVMSG #r :{marker}")
            guest.barrier()
            for peer in attached:
                peer.barrier()
            verify_numbered_events(markers, guest_nick, attached)

        # Account owner A registers, then binds the ML-DSA-65 cert on its own
        # ordinary TLS connection.
        a = Peer(stack, "A", tls_port, trust, cert_a)
        a.register(account)
        require(found(a.run(f"REGISTER {account} * {password}", AUTH_TIMEOUT),
                      rb"REGISTER SUCCESS " + account_bytes),
                "A: REGISTER did not succeed")
        require(found(a.run(f"CERTADD {password}", AUTH_TIMEOUT),
                      rb"fingerprint " + fp_a.encode("ascii") + rb" bound to " + account_bytes),
                "A: CERTADD did not bind certificate A")
        require(found(a.run("JOIN #r"), rb" 366 "), "A: JOIN #r did not complete")

        # G is an independent accountless room member. A sees its one JOIN.
        guest = Peer(stack, "G", tls_port, trust)
        guest.register(guest_nick)
        require(found(guest.run("JOIN #r"), rb" 366 "), "G: JOIN #r did not complete")
        a.barrier()
        join_count = sum(
            bool(re.match(rb"^:" + guest_nick.encode("ascii") + rb"!\S+ JOIN ", line))
            for line in a.seen
        )
        require(join_count == 1, "A: expected exactly one JOIN from G")
        guest_mark = len(guest.seen)

        # B presents a distinct ML-DSA cert, attaches to the existing account,
        # and restores the same canonical channel member.
        b = Peer(stack, "B", tls_port, trust, cert_b)
        b.register(attaching_nick)
        attached_lines = b.run(f"IDENTIFY *ATTACH {account} {password}", AUTH_TIMEOUT)
        require(found(attached_lines, rb"You are now attached as " + account_bytes),
                "B: attach was not confirmed")
        require(found(attached_lines, rb"^:" + account_bytes + rb"!\S+ JOIN :?#r\b"),
                "B: room JOIN was not restored")
        require(found(attached_lines,
                      rb" 353 \S+ \S+ #r :(?:\S+ )*[@+%&~!]*" + account_bytes + rb"(?: |$)"),
                "B: NAMES did not list the canonical nick")

        names = [
            nick.lstrip(b"@+%&~!")
            for line in guest.run("NAMES #r")
            if b" 353 " in line and b" :" in line
            for nick in line.split(b" :", 1)[1].split()
        ]
        require(names.count(account_bytes) == 1 and names.count(attaching_nick.encode("ascii")) == 0
                and guest_nick.encode("ascii") in names,
                "G: NAMES does not show one canonical account nick")
        event(1, guest, (a, b))

        b_message = f"bmsg-{secrets.token_hex(4)}"
        b.send(f"PRIVMSG #r :{b_message}")
        b.barrier()
        guest.barrier()
        received = [line for line in guest.seen if b_message.encode("ascii") in line]
        require(len(received) == 1 and received[0].startswith(b":" + account_bytes + b"!")
                and received[0].endswith(b" PRIVMSG #r :" + b_message.encode("ascii")),
                "G: B's message was not sent from the canonical nick")
        require(not any(re.match(rb"^:\S+ (?:JOIN|NICK|QUIT) ", line)
                        for line in guest.seen[guest_mark:]),
                "G: attachment caused a JOIN, NICK, or QUIT")

        # Normal CERTADD binds the certificate on B's physical TLS connection.
        require(found(b.run(f"CERTADD {password}", AUTH_TIMEOUT),
                      rb"fingerprint " + fp_b.encode("ascii") + rb" bound to " + account_bytes),
                "B: CERTADD did not bind certificate B")
        both = sorted((fp_a, fp_b))
        require(certlist(a) == both and certlist(b) == both,
                "CERTLIST is not exactly {A, B} on both attached clients")
        event(2, guest, (a, b))

        # Removing A affects future logins only; both already attached clients
        # stay live while B becomes the account's only certificate binding.
        require(found(b.run(f"CERTDEL {fp_a}"),
                      rb"fingerprint " + fp_a.encode("ascii") + rb" removed from " + account_bytes),
                "B: CERTDEL did not remove certificate A")
        require(certlist(b) == [fp_b] and certlist(a) == [fp_b],
                "CERTLIST is not exactly [B] after replacement")
        event(3, guest, (a, b))

        # Prove the WAL-backed binding accepts B and rejects the removed A for
        # fresh SASL EXTERNAL logins without disturbing the held attachments.
        b2 = Peer(stack, "B2", tls_port, trust, cert_b)
        b2.register("c" + secrets.token_hex(4), sasl_account=account)
        b2.barrier()
        b2.quit()

        a2 = Peer(stack, "A2", tls_port, trust, cert_a)
        a2.register("d" + secrets.token_hex(4), sasl_fails=True)
        a2.barrier()
        require(not any(re.match(rb"^:\S+ (?:900|903|330) ", line) for line in a2.seen),
                "A2: removed certificate authenticated")
        a2.quit()

        require(node.process.poll() is None, "daemon exited during the run")
        for peer in (a, b, guest):
            peer.quit()
        require(node.process.poll() is None, "daemon exited after client QUITs")
        secret = password.encode("ascii")
        require(not any(secret in line for peer in PEERS for line in peer.seen),
                "password appeared in a client transcript")
        require(secret not in node.log_path.read_bytes(), "password appeared in daemon.log")

    print("PASS: ML-DSA certificate replacement preserved attached clients")


if __name__ == "__main__":
    try:
        main()
    except recovery.RecoveryFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"FAIL: unexpected {type(exc).__name__}", file=sys.stderr)
        sys.exit(1)
