#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise one Linux ML-DSA signer with several separate loopback TLS workers.

Each trial uses fresh inherited sockets and a single private key input. Real
OpenSSL connections pause at HelloRetryRequest to keep several pins live.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

import armor_custody_interop as custody
import armor_custody_strict as strict
import armor_mixed_hrr_gate as gate
import armor_mldsa_client_interop as trace
import armor_mldsa_server_interop as server

require = custody.require
PIPE = subprocess.PIPE


def child(stack, command, fds=(), *, private=False, peer=False):
    proc = stack.enter_context(subprocess.Popen(
        command, pass_fds=fds, close_fds=True,
        stdin=PIPE if private or peer else subprocess.DEVNULL,
        stdout=PIPE, stderr=subprocess.STDOUT if peer else PIPE,
    ))
    stack.callback(proc.kill)
    return proc


def endpoint_pairs(stack, count):
    left, right = [], []
    for _ in range(count):
        source, destination = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        left.append(stack.enter_context(source))
        right.append(stack.enter_context(destination))
    return left, right


def signer_args(args, identity, state, source, left, refresh):
    descriptors = ",".join(str(channel.fileno()) for channel in left)
    command = custody.process_command(
        args.qemu, args.signer, descriptors, identity.scheme, identity.ca["der"], identity.leaf,
        "--crl", source[0], source[1], "--bootstrap-crl-state", state,
    )
    if refresh:
        command.extend(("--refresh-crl", str(refresh[0]), str(refresh[1])))
    return command


@contextmanager
def batch(args, identity, state, source, count, *, refresh=None, idle=False):
    with ExitStack() as stack:
        left, right = endpoint_pairs(stack, count)
        command = signer_args(args, identity, state, source, left, refresh)
        signer = child(stack, command, tuple(ch.fileno() for ch in left), private=True)
        for ch in left:
            ch.close()
        workers = []
        # Intentionally leave slot 1 without a TLS process in the deadline
        # trial. It has a live peer endpoint but receives no selection.
        for ch in right[int(idle):]:
            command = custody.process_command(
                args.qemu, args.server, ch.fileno(), identity.scheme, identity.ca["der"], identity.leaf,
            )
            workers.append(child(stack, command, (ch.fileno(),)))
            ch.close()
        signer.stdin.write(identity.key)
        signer.stdin.close()
        listeners = []
        for worker in workers:
            address, _ = custody.wait_for_listening(worker)
            listeners.append((worker, address))
        require(len({addr for _, addr in listeners}) == len(workers),
                "workers did not establish distinct listeners")
        yield signer, listeners


def check_signer(signer, identity, outcomes):
    status = signer.wait(timeout=13)
    signed = f"SIGNED {identity.scheme}"
    expected = b"".join(
        f"SLOT {i} {signed if result == 'SIGNED' else result}\n".encode("ascii")
        for i, result in enumerate(outcomes, 1)
    )
    failed = "FAILED" in outcomes
    require(status == int(failed) and signer.stdout.read() == expected and
            signer.stderr.read() == (b"armor_custody_signer: failed\n" if failed else b""),
            "unexpected per-slot outcome, status or diagnostics")


def check_tls(worker, status, out, err):
    result = worker.communicate(timeout=5)
    require(worker.returncode == status and result == (out, err), "unexpected TLS worker result")


def hold_retry(stack, args, listener, identity, index):
    worker, address = listener
    relay = stack.enter_context(gate.HRRGate(("127.0.0.1", int(address.split(":")[1]))))
    suite = server.SUITES[index % len(server.SUITES)]
    command = server.openssl_client_args(
        args.openssl, f"127.0.0.1:{relay.address[1]}", identity.ca["cert"], suite, True,
    )
    peer = child(stack, (*command, "-ign_eof"), peer=True)
    return relay, worker, peer, suite


def finish_retry(held, identity, *, success):
    relay, worker, peer, suite = held
    raw, _ = peer.communicate(server.ECHO if success else None, timeout=8)
    if success:
        require(peer.returncode == 0, "expected an authenticated echo")
        server.check_open_ssl_session(raw, identity.leaf, identity.scheme, suite, True, server.ECHO)
        closes = [line for line in raw.splitlines() if line.startswith(b"<<< ")
                  and b"Alert" in line and b"close_notify" in line]
        require(len(closes) == 1, "missing authenticated shutdown")
        relay.confirm_verified_close()
        expected = server.pass_line(identity.scheme, True, "A", len(server.ECHO))
        check_tls(worker, 0, (expected + "\n").encode("ascii"), b"")
    else:
        require(peer.returncode == 1 and server.ECHO not in raw, "expected refusal after retry")
        server.check_openssl_hrr_failure(raw, "")
        for kind in (b"Certificate", b"CertificateVerify", b"Finished"):
            require(not trace.handshake_blocks(raw, b"<<<", kind), "unexpected authentication flight")
        check_tls(worker, 1, b"", b"armor_custody_server: InternalError\n")


def overlapping(args, work, identity, first, refresh, count, success, *, late_list=None):
    state = custody.state_directory(work, f"overlap-{count}")
    with batch(args, identity, state, first, count, refresh=refresh) as (signer, listeners):
        with ExitStack() as stack:
            held = [hold_retry(stack, args, item, identity, i) for i, item in enumerate(listeners)]
            for relay, worker, peer, _ in held:
                receipt = relay.wait_ready()
                require(receipt.count == 1 and receipt.random == gate.HRR_RANDOM,
                        "overlap requires a genuine held retry in every slot")
                require(worker.poll() is None and peer.poll() is None, "early worker exit")
            # Release the siblings together before collecting any results.
            # Keep slot 1 pinned until every sibling has terminated.
            for relay, *_ in reversed(held[1:]):
                relay.release()
            for sibling in reversed(held[1:]):
                finish_retry(sibling, identity, success=success)
            require(signer.poll() is None and held[0][1].poll() is None,
                    "signer or first slot exited while its retry was held")
            if late_list is not None:
                # A list that appears after the failed refresh cannot rescue
                # a sibling pin. A fresh owner must recover the issuer state.
                refresh[0].write_bytes(late_list.read_bytes())
            held[0][0].release()
            finish_retry(held[0], identity, success=success)
        check_signer(signer, identity, ["SIGNED" if success else "FAILED"] * count)
    return state, custody.record_bytes(state)


def cancellation(args, work, issuer, identity, first, reference):
    state = custody.state_directory(work, "cancellation")
    started = time.monotonic()
    with batch(args, identity, state, first, 4, idle=True) as (signer, listeners), ExitStack() as stack:
        (cancelled, addr), retry, (successful, peer) = listeners
        relay, pinned, client, _ = hold_retry(stack, args, retry, identity, 0)
        require(relay.wait_ready().count == 1, "cancellation needs a real pin")
        with socket.create_connection(("127.0.0.1", int(addr.split(":")[1])), timeout=3):
            pass
        check_tls(cancelled, 1, b"", b"armor_custody_server: ConnectionClosed\n")
        relay.cancel_at_retry()
        raw, _ = client.communicate(timeout=4)
        require(client.returncode == 1 and not server.SERVER_HELLO_RE.search(raw),
                "cancelled client received a handshake flight")
        check_tls(pinned, 1, b"", b"armor_custody_server: ConnectionClosed\n")
        strict.strict_armor(args, peer, identity, issuer, False)
        expected = server.pass_line(identity.scheme, False, "A", 0)
        check_tls(successful, 0, (expected + "\n").encode("ascii"), b"")
        require(signer.poll() is None and time.monotonic() - started < 10,
                "idle endpoint delayed a different TLS connection")
        check_signer(signer, identity, ["FAILED", "CANCELLED", "CANCELLED", "SIGNED"])
        require(time.monotonic() - started >= 10, "idle endpoint failed before its deadline")
    require(custody.record_bytes(state) == reference, "slot termination changed the issuer record")


def invalid_batch(args, work, identity, source, reason):
    state = custody.state_directory(work, reason)
    with ExitStack() as stack:
        left, _ = endpoint_pairs(stack, 9 if reason == "capacity" else 1)
        if reason == "duplicate":
            left.append(left[0])
        elif reason == "alias":
            left.append(stack.enter_context(left[0].dup()))
        command = signer_args(args, identity, state, source, left, None)
        signer = child(stack, command, tuple({ch.fileno() for ch in left}), private=True)
        # Keep stdin open and empty. Rejection must precede a key read.
        require(signer.wait(timeout=4) == 1 and not signer.stdout.read() and
                signer.stderr.read() == b"armor_custody_signer: failed\n",
                "invalid slot set accepted or not rejected before key input")
    require(not (state / custody.STATE_RECORD).exists(), "invalid descriptors created issuer state")


def exercise(args, work, issuer):
    work.mkdir(mode=0o700)
    identities, first, second, withdrawn = strict.provision(args.openssl, work, issuer)
    retiring = identities["mldsa65"]
    replacement = identities["mldsa44"]
    if issuer == "mldsa65":
        for reason in ("duplicate", "alias", "capacity"):
            invalid_batch(args, work, retiring, first, reason)
        print("PASS duplicate, aliased and over-capacity descriptor lists refused before seed input")

    # Independently verified records from single-channel controls.
    reference = custody.state_directory(work, "reference")
    original = strict.accept(args, retiring, issuer, reference, first, bootstrap=True)
    renewed = strict.accept(args, retiring, issuer, reference, second)
    revoked = strict.accept(args, replacement, issuer, reference, withdrawn)
    require(len({original, renewed, revoked}) == 3, "reference list did not advance")

    # Cover each signing scheme and both TLS transcript hashes at full capacity.
    _, saved = overlapping(args, work, identities[issuer], first, second, 8, True)
    require(saved == renewed, "shared refresh did not persist the expected issuer decision")

    closed, saved = overlapping(args, work, retiring, first, withdrawn, 4, False)
    require(saved == revoked, "withdrawal did not persist the expected issuer decision")
    strict.refuse_restart(args, retiring, closed, second, revoked)
    require(strict.accept(args, replacement, issuer, closed, withdrawn) == revoked,
            "replacement could not reopen the issuer state")

    missing = (work / "missing.crl", first[1])
    failed, pending = overlapping(args, work, retiring, first, missing, 2, False, late_list=second[0])
    require(pending not in (original, renewed, revoked), "missing refresh left no pending state")
    strict.refuse_restart(args, retiring, failed, first, pending)
    require(strict.accept(args, retiring, issuer, failed, second) == renewed,
            "newer list did not recover a failed refresh")

    cancellation(args, work, issuer, retiring, first, original)
    print(f"PASS issuer={issuer} overlap=8 withheld=6 controls=5 restarts_refused=2 "
          "idle=1 cancelled=2 direct=1")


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
    with tempfile.TemporaryDirectory(prefix="custody-batch-", dir=custody.cache_directory()) as tmp:
        for issuer in server.SCHEMES:
            exercise(args, Path(tmp) / issuer, issuer)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Child diagnostics can contain work paths or test identities.
        print(f"FAIL custody batch ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
