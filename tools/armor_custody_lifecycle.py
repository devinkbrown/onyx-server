#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Timing and cancellation checks for disposable Linux custody workers.

Pause a child after it has started waiting for input. Resume it either
promptly or after the deadline, with the same input already queued.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

import armor_custody_interop as custody
import armor_custody_strict as strict
import armor_mixed_hrr_gate as gate
import armor_mldsa_server_interop as server

require = custody.require
SHORT = 0.05
LATE = 10.6


@contextlib.contextmanager
def paused(child):
    child.send_signal(signal.SIGSTOP)
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            stop = os.waitid(os.P_PID, child.pid, os.WSTOPPED | os.WNOHANG)
            if stop:
                require(stop.si_status == signal.SIGSTOP, "unexpected child stop")
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("suspension timed out")
        yield
    finally:
        child.send_signal(signal.SIGCONT)


def input_deadline(args, work, identity, source, late):
    state = custody.state_directory(work, f"input-{late}")
    local, remote = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with local, remote, contextlib.ExitStack() as stack:
        local.settimeout(4)
        command = custody.process_command(
            args.qemu, args.signer, remote.fileno(), identity.scheme, identity.ca["der"],
            identity.leaf, "--crl", source[0], source[1], "--bootstrap-crl-state", state,
        )
        signer = stack.enter_context(subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=(remote.fileno(),),
        ))
        stack.callback(signer.kill)
        remote.close()
        signer.stdin.write(identity.key)
        signer.stdin.flush()
        # Leave the pipe open once the entire valid input is consumed.
        until = time.monotonic() + 4
        while struct.unpack("i", fcntl.ioctl(signer.stdin, termios.FIONREAD, bytes(4)))[0]:
            require(time.monotonic() < until and signer.poll() is None, "input was not consumed")
            time.sleep(0.01)
        with paused(signer):
            signer.stdin.close()
            time.sleep(LATE if late else SHORT)
        ready = local.recv(128)
        if late:
            require(not ready and signer.wait(timeout=3) == 1 and not signer.stdout.read()
                    and signer.stderr.read() == b"armor_custody_signer: failed\n",
                    "late EOF was accepted or produced the wrong failure")
            require(not (state / custody.STATE_RECORD).exists(), "late EOF changed persistent state")
        else:
            require(len(ready) == 68 and ready[:2] == bytes((1, 1)), "timely EOF rejected")
            local.sendall(bytes((1, 6)))  # v1 CANCEL before selection
            require(signer.wait(timeout=3) == 0 and signer.stdout.read() == b"CANCELLED\n"
                    and not signer.stderr.read(), "timely control failed to cancel cleanly")
            custody.record_bytes(state)


def listener_deadline(args, work, identity, source, late):
    state = custody.state_directory(work, f"accept-{late}")
    with strict.pair(args, identity, state, source, bootstrap=True) as (signer, tls):
        addr, line = custody.wait_for_listening(tls)
        time.sleep(0.1)
        with paused(tls):
            with socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), timeout=2):
                time.sleep(LATE if late else SHORT)
        tls.wait(timeout=4)
        result = custody.finish_pair(signer, tls, line)
        if late:
            require(result == (1, 1, b"", b"armor_custody_signer: failed\n",
                               line, b"armor_custody_server: AcceptTimeout\n"),
                    "expired accept was not refused at the listener")
        else:
            require(result == (0, 1, b"CANCELLED\n", b"", line, b"armor_custody_server: ConnectionClosed\n"),
                    "timely accept did not reach client disconnect")


def signer_at_retry(args, work, identity, source, interrupted):
    state = custody.state_directory(work, f"retry-{interrupted}")
    with strict.pair(args, identity, state, source, bootstrap=True) as (signer, tls):
        addr, line = custody.wait_for_listening(tls)
        history = custody.record_bytes(state)
        with gate.HRRGate(("127.0.0.1", int(addr.split(":")[1]))) as relay:
            target = f"127.0.0.1:{relay.address[1]}"
            command = server.openssl_client_args(args.openssl, target, identity.ca["cert"],
                                                  server.SUITES[0], True)
            with contextlib.ExitStack() as stack:
                client = stack.enter_context(subprocess.Popen(
                    (*command, "-ign_eof"), stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                ))
                stack.callback(client.kill)
                receipt = relay.wait_ready()
                require(receipt.count == 1 and receipt.random == gate.HRR_RANDOM,
                        "missing real HelloRetryRequest")
                require(signer.poll() is None and tls.poll() is None,
                        "workers exited before the selection cut")
                if interrupted:
                    signer.terminate()
                    require(signer.wait(timeout=3) == -signal.SIGTERM, "signer did not terminate")
                relay.release()
                raw, _ = client.communicate(server.ECHO, timeout=8)
                result = custody.finish_pair(signer, tls, line)
                if interrupted:
                    require(client.returncode == 1 and server.ECHO not in raw,
                            "client succeeded after losing the signer")
                    server.check_openssl_hrr_failure(raw, "")
                    require(result == (-signal.SIGTERM, 1, b"", b"", line, b"armor_custody_server: InternalError\n"),
                            "unexpected response to lost signing authority")
                else:
                    require(client.returncode == 0, "positive HRR control failed")
                    server.check_open_ssl_session(raw, identity.leaf, identity.scheme,
                                                  server.SUITES[0], True, server.ECHO)
                    custody.check_success_receipts(result, scheme=identity.scheme, hrr=True,
                                                   generation="A", echoed=len(server.ECHO), work=work)
                    closes = [record for record in raw.splitlines() if record.startswith(b"<<< ")
                              and b"Alert" in record and b"close_notify" in record]
                    require(len(closes) == 1, "expected one incoming close notification")
                    relay.confirm_verified_close()
        require(custody.record_bytes(state) == history, "interruption altered the issuer record")
    # Prove a new owner can reopen the same state and finish a new exchange.
    require(strict.accept(args, identity, "mldsa65", state, source) == history,
            "successor could not resume issuer custody")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)
    with tempfile.TemporaryDirectory(prefix="custody-time-", dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        identities, source, _, _ = strict.provision(args.openssl, work, "mldsa65")
        identity = identities["mldsa65"]
        for test in (signer_at_retry, input_deadline, listener_deadline):
            for fault in (False, True):
                test(args, work, identity, source, fault)
            print(f"PASS {test.__name__} control and interruption", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody lifecycle ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
