#!/usr/bin/env python3
"""Exercise the experimental Armor issuer CRL floor across interruption/restart.

    python3 -B tools/armor_mldsa_state_restart.py \
        --server .zig-cache/armor-mldsa-server \
        --openssl /path/to/openssl

All credentials, state, logs, and the FIFO are disposable and private under
this repository's .zig-cache. TLS stays on loopback; the server seed goes only
to its stdin. The interrupted process is the only process force-terminated.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import errno
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import armor_mldsa_issuer_interop as issuer
import armor_mldsa_server_interop as server_peer
from armor_mldsa_sign_interop import command

ROOT = Path(__file__).resolve().parents[1]
SCHEME = "mldsa65"
MAX_U159 = (1 << 159) - 1
STATE_RECORD_NAME = "issuer-crl-state"


def server_command(
    executable: Path,
    ca_der: Path,
    leaf_der: Path,
    crl: Path,
    minimum: int,
    state: Path,
    bootstrap: bool = False,
) -> list[str]:
    return [
        str(executable), SCHEME, "stable", str(ca_der), str(leaf_der),
        "--crl", str(crl), str(minimum),
        "--bootstrap-crl-state" if bootstrap else "--crl-state", str(state),
    ]


def tbs_and_update(crl_path: Path) -> tuple[bytes, int, bytes, bytes]:
    raw = crl_path.read_bytes()
    outer_tag, outer, outer_end = issuer.read_der_tlv(raw, 0)
    issuer.check(outer_tag == 0x30 and outer_end == len(raw), "CRL outer DER sequence is invalid")
    tbs_tag, tbs, tbs_end = issuer.read_der_tlv(outer, 0)
    issuer.check(tbs_tag == 0x30 and tbs_end <= len(outer), "CRL TBS sequence is invalid")

    cursor = 0
    tag, _, cursor = issuer.read_der_tlv(tbs, cursor)
    if tag == 0x02:  # X.509 v2 CRL version.
        tag, _, cursor = issuer.read_der_tlv(tbs, cursor)
    issuer.check(tag == 0x30, "CRL signature algorithm is missing")
    tag, _, cursor = issuer.read_der_tlv(tbs, cursor)
    issuer.check(tag == 0x30, "CRL issuer is missing")
    update_tag, update, cursor = issuer.read_der_tlv(tbs, cursor)
    next_tag, next_update, _ = issuer.read_der_tlv(tbs, cursor)
    issuer.check(update_tag in (0x17, 0x18) and next_tag in (0x17, 0x18),
                 "CRL update fields are not ASN.1 times")
    issuer.check(update_tag == next_tag, "CRL update fields use inconsistent time types")
    return tbs, update_tag, update, next_update


def issue_crl(
    openssl: str,
    ca: dict[str, Path],
    work: Path,
    index: int,
    number: int,
    base: datetime,
    delay: int = 0,
) -> Path:
    crl_number = ca["dir"] / "crlnumber"
    crl_number.write_text(f"{number:040x}\n", encoding="ascii")
    last_update = (base + timedelta(seconds=-130 + delay)).strftime("%Y%m%d%H%M%SZ")
    next_update = (base + timedelta(seconds=50000 + delay)).strftime("%Y%m%d%H%M%SZ")
    pem = work / f"{index}.crl.pem"
    der = work / f"{index}.crl.der"
    command(
        openssl, "ca", "-batch", "-gencrl", "-config", ca["config"],
        "-crlexts", "crl_ext", "-out", pem,
        "-crl_lastupdate", last_update, "-crl_nextupdate", next_update,
    )
    command(openssl, "crl", "-in", pem, "-outform", "DER", "-out", der)
    command(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-verify", "-CAfile", ca["cert"])
    issuer.check_crl_number_encoding(der.read_bytes(), number)
    return der


def refuse(
    executable: Path,
    ca_der: Path,
    leaf_der: Path,
    key: bytes,
    state: Path,
    crl: Path,
    reason: str,
    minimum: int = 0,
    *,
    checkpoint: bytes | None = None,
    bootstrap: bool = False,
) -> None:
    command_line = server_command(executable, ca_der, leaf_der, crl, minimum, state, bootstrap)
    if checkpoint is not None:
        command_line.extend(("--crl-checkpoint", checkpoint.hex()))
    result = subprocess.run(
        command_line,
        input=key,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=8,
        check=False,
    )
    expected = f"armor_mldsa_server: {reason}\n".encode("ascii")
    issuer.check(
        result.returncode == 1 and result.stdout == b"" and result.stderr == expected,
        f"server did not refuse the CRL with {reason}",
    )


def exchange(
    executable: Path,
    openssl: str,
    work: Path,
    ca: dict[str, Path],
    leaf_der: Path,
    key: bytes,
    state: Path,
    crl: Path,
    name: str,
    bootstrap: bool = False,
) -> None:
    log = work / f"{name}.server.log"
    peer_log = work / f"{name}.peer.log"
    with log.open("wb") as output:
        with subprocess.Popen(
            server_command(executable, ca["der"], leaf_der, crl, 0, state, bootstrap),
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.STDOUT,
        ) as process:
            try:
                issuer.check(process.stdin is not None, "server stdin was unavailable")
                process.stdin.write(key)
                process.stdin.close()
                address = server_peer.wait_listening(process, log)
                server_peer.openssl_echo(
                    openssl, address, ca["cert"], server_peer.SUITES[1], True,
                    leaf_der, SCHEME, peer_log,
                )
                server_peer.server_result(
                    process,
                    log,
                    (server_peer.pass_line(SCHEME, True, "A", len(server_peer.ECHO)),),
                )
            finally:
                if process.stdin is not None and not process.stdin.closed:
                    process.stdin.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def interrupt_during_list_read(
    executable: Path,
    work: Path,
    ca_der: Path,
    leaf_der: Path,
    key: bytes,
    state: Path,
    origin: Path,
    minimum: int,
) -> None:
    record = state / STATE_RECORD_NAME
    before = record.read_bytes()
    fifo = work / "expected-list.der"
    os.mkfifo(fifo, 0o600)
    process = subprocess.Popen(
        server_command(executable, ca_der, leaf_der, fifo, minimum, state),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    writer: int | None = None
    try:
        issuer.check(process.stdin is not None, "interrupted server stdin was unavailable")
        process.stdin.write(key)
        process.stdin.close()

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and process.poll() is None:
            try:
                writer = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError as exc:
                if exc.errno != errno.ENXIO:
                    raise
                time.sleep(0.01)

        issuer.check(writer is not None and process.poll() is None,
                     "server did not block while opening the private CRL FIFO")
        issuer.check(record.read_bytes() != before,
                     "raised CRL minimum was not persisted before list acquisition")
        refuse(executable, ca_der, leaf_der, key, state, origin, "DirectoryBusy")

        # Kill only the server process started above while it is blocked on the FIFO.
        process.kill()
        return_code = process.wait(timeout=4)
        stdout = process.stdout.read() if process.stdout is not None else b""
        issuer.check(return_code == -signal.SIGKILL and stdout == b"",
                     "interrupted server did not stop cleanly at the controlled FIFO")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()
        if writer is not None:
            os.close(writer)


def run_case(executable: Path, openssl: str, work: Path) -> int:
    ca = issuer.p256_ca(openssl, work)
    issuer.configure_p256_crl_counter(openssl, ca, issuer.FIRST_CRL_NUMBER)
    identity = issuer.make_direct_identities(openssl, work, ca)[SCHEME]
    key_profile = identity.get("key_server")
    leaf_profile = identity.get("server")
    issuer.check(isinstance(key_profile, dict) and isinstance(leaf_profile, dict),
                 "P-256 ML-DSA server identity was incomplete")
    key = key_profile.get("encoded")
    leaf_der = leaf_profile.get("der")
    issuer.check(isinstance(key, bytes) and isinstance(leaf_der, Path),
                 "P-256 ML-DSA server identity fields were invalid")

    state = work / "state"
    state.mkdir(mode=0o700)
    state.chmod(0o700)
    issuer.check(state.stat().st_mode & 0o7777 == 0o700, "CRL state fixture is not private")
    number = issuer.FIRST_CRL_NUMBER
    issuer.check(number == MAX_U159 - 1 and number + 1 == MAX_U159 and number.bit_length() == 159,
                 "CRL fixtures are not at the intended U159 boundary")

    base = datetime.now(timezone.utc)
    origin = issue_crl(openssl, ca, work, 1, number, base)
    repeated = issue_crl(openssl, ca, work, 2, number, base)
    conflict = issue_crl(openssl, ca, work, 3, number, base, delay=1)
    earlier = issue_crl(openssl, ca, work, 4, number + 1, base, delay=-1)
    next_good = issue_crl(openssl, ca, work, 5, number + 1, base, delay=2)

    origin_tbs, origin_time_tag, origin_update, _ = tbs_and_update(origin)
    repeated_tbs, repeated_time_tag, repeated_update, _ = tbs_and_update(repeated)
    conflict_tbs, conflict_time_tag, conflict_update, _ = tbs_and_update(conflict)
    earlier_tbs, earlier_time_tag, earlier_update, _ = tbs_and_update(earlier)
    next_tbs, next_time_tag, next_update, _ = tbs_and_update(next_good)
    issuer.check(origin.read_bytes() != repeated.read_bytes() and origin_tbs == repeated_tbs and
                 origin_time_tag == repeated_time_tag and origin_update == repeated_update,
                 "same-number CRL was not re-signed over identical TBS bytes")
    issuer.check(conflict_tbs != origin_tbs and conflict_time_tag == origin_time_tag and
                 conflict_update > origin_update,
                 "same-number conflict did not carry distinct, newer TBS bytes")
    issuer.check(earlier_tbs != origin_tbs and earlier_time_tag == origin_time_tag and
                 earlier_update < origin_update,
                 "higher-number regression CRL did not move thisUpdate backwards")
    issuer.check(next_tbs != origin_tbs and next_time_tag == origin_time_tag and
                 next_update > origin_update,
                 "successor CRL did not carry a newer thisUpdate")

    exchange(executable, openssl, work, ca, leaf_der, key, state, origin, "bootstrap", bootstrap=True)
    record = state / STATE_RECORD_NAME
    retained = record.read_bytes()
    refuse(executable, ca["der"], leaf_der, key, state, origin, "CrlNumberTooHigh", 1 << 159)

    # A second valid ECDSA signature over the same issuer-owned TBS is idempotent.
    exchange(executable, openssl, work, ca, leaf_der, key, state, repeated, "duplicate")
    issuer.check(record.read_bytes() == retained,
                 "same issuer number and TBS changed the retained CRL state")
    refuse(executable, ca["der"], leaf_der, key, state, conflict, "CrlNumberConflict")
    refuse(executable, ca["der"], leaf_der, key, state, earlier, "CrlUpdateRollback")

    # Verify each competing signed history independently. An absent input file
    # distinguishes reconciliation failure from later list validation.
    missing = work / "unavailable.der"
    for name, alternate, reason in (
        ("conflict", conflict, "CrlNumberConflict"),
        ("regression", earlier, "CrlUpdateRollback"),
    ):
        other = work / name
        other.mkdir(mode=0o700)
        exchange(executable, openssl, work, ca, leaf_der, key, other, alternate, name, bootstrap=True)
        other_record = other / STATE_RECORD_NAME
        competing = other_record.read_bytes()
        refuse(executable, ca["der"], leaf_der, key, state, missing, reason, checkpoint=competing)
        refuse(executable, ca["der"], leaf_der, key, other, missing, reason, checkpoint=retained)
        issuer.check(record.read_bytes() == retained and other_record.read_bytes() == competing,
                     f"{name} reconciliation changed an issuer record")

    interrupt_during_list_read(
        executable, work, ca["der"], leaf_der, key, state, origin, number + 1,
    )
    refuse(executable, ca["der"], leaf_der, key, state, origin, "CrlNumberTooLow")
    exchange(executable, openssl, work, ca, leaf_der, key, state, next_good, "recovered")
    refuse(executable, ca["der"], leaf_der, key, state, origin, "CrlNumberTooLow")

    # A checkpoint alone cannot bootstrap a missing store implicitly. Explicit
    # recovery saves the known minimum even when the first list is unavailable.
    latest = record.read_bytes()
    recovered = work / "new-store"
    recovered.mkdir(mode=0o700)
    refuse(executable, ca["der"], leaf_der, key, recovered, next_good, "RecordMissing", checkpoint=latest)
    refuse(executable, ca["der"], leaf_der, key, recovered, missing, "FileNotFound",
           checkpoint=latest, bootstrap=True)
    issuer.check((recovered / STATE_RECORD_NAME).read_bytes() == latest, "bootstrap lost its checkpoint")
    refuse(executable, ca["der"], leaf_der, key, recovered, origin, "CrlNumberTooLow", checkpoint=retained)
    exchange(executable, openssl, work, ca, leaf_der, key, recovered, next_good, "recovered-store")
    issuer.check((recovered / STATE_RECORD_NAME).read_bytes() == latest, "older checkpoint lowered the floor")
    return 6


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="experimental Armor ML-DSA server executable")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL executable")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        raise RuntimeError("issuer CRL restart test is Linux-only")

    executable = args.server.resolve()
    issuer.check(executable.is_file() and os.access(executable, os.X_OK),
                 "experimental server executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-state-restart-", dir=cache) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            echoes = run_case(executable, openssl, work)
        issuer.check(echoes == 6, "restart test did not complete all six HRR echoes")
        print("PASS issuer CRL state restart: U159 boundary, TBS duplicate, rollback, interrupted "
              "floor persistence, incompatible histories, explicit recovery and 6 HRR echoes")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA CRL state restart: {exc}")
