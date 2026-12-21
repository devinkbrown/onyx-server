#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check expiry-driven CRL refresh and fixed-cadence refresh on local workers."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import sys
import tempfile
import time

import armor_custody_batch as batch
import armor_custody_interop as custody
import armor_custody_service as service
import armor_custody_strict as strict
import armor_mixed_interop as mixed
import armor_mldsa_server_interop as server
import armor_mldsa_sign_interop as mldsa
import armor_pq_authority as authority

require = custody.require
ISSUER = "mldsa65"
INTERVAL_MS = 60_000
MAX_WAIT_SECONDS = 60.0
PIN_MARGIN_SECONDS = 8.0


def issue_crl(openssl: str, ca: dict[str, Path], work: Path, label: str, number: int,
              last_update: datetime, next_update: datetime) -> tuple[Path, int, datetime, datetime]:
    """Sign one ML-DSA CRL with explicit update times and verify its issuer."""
    require(number > 0, "fixture CRL number is invalid")
    number_file = ca["dir"] / "crlnumber"
    number_file.write_text(f"{number:040x}\n", encoding="ascii")
    pem = work / f"{label}.crl.pem"
    der = work / f"{label}.crl.der"
    fmt = "%Y%m%d%H%M%SZ"
    mldsa.command(
        openssl, "ca", "-batch", "-gencrl", "-config", ca["config"],
        "-crlexts", "crl_ext", "-out", pem,
        "-crl_lastupdate", last_update.strftime(fmt),
        "-crl_nextupdate", next_update.strftime(fmt),
    )
    mldsa.command(openssl, "crl", "-in", pem, "-outform", "DER", "-out", der)

    text = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-text", "-noout").decode(
        "ascii", "replace",
    )
    algorithm = authority._issuer_algorithm(openssl, ca)
    signature_algorithms = re.findall(r"(?mi)^\s*Signature Algorithm: ([^\r\n]+)$", text)
    require("Version 2 (0x1)" in text and len(signature_algorithms) == 2 and
            all(value.strip() == algorithm for value in signature_algorithms),
            "OpenSSL emitted a CRL with the wrong version or issuer signature")
    verified = mldsa.invoke(
        openssl, "crl", "-in", der, "-inform", "DER", "-verify", "-CAfile", ca["cert"], "-noout",
    )
    verify_output = (verified.stdout + verified.stderr).decode("ascii", "replace")
    require(verified.returncode == 0 and "verify OK" in verify_output,
            "OpenSSL did not verify the generated CRL")
    number_result = mldsa.invoke(openssl, "crl", "-in", der, "-inform", "DER", "-noout", "-crlnumber")
    number_text = (number_result.stdout + number_result.stderr).decode("ascii", "replace")
    match = re.search(r"(?mi)^\s*crlNumber=0x?([0-9a-f]+)\s*$", number_text)
    require(number_result.returncode == 0 and match is not None and int(match.group(1), 16) == number,
            "OpenSSL emitted an unexpected CRL number")

    parsed_last = read_update(openssl, der, "-lastupdate")
    parsed_next = read_update(openssl, der, "-nextupdate")
    require(parsed_last == last_update and parsed_next == next_update,
            "OpenSSL changed an explicit CRL update time")
    return der, number, parsed_last, parsed_next


def read_update(openssl: str, der: Path, option: str) -> datetime:
    raw = mldsa.command(openssl, "crl", "-in", der, "-inform", "DER", "-noout", option)
    text = raw.decode("ascii", "strict").strip()
    key, separator, value = text.partition("=")
    expected_key = "lastUpdate" if option == "-lastupdate" else "nextUpdate"
    require(separator == "=" and key == expected_key, "OpenSSL omitted a CRL update time")
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def wait_until_epoch(target: float, *, timeout: float = MAX_WAIT_SECONDS) -> None:
    deadline = time.monotonic() + timeout
    while True:
        remaining = target - time.time()
        if remaining <= 0:
            return
        require(time.monotonic() < deadline, "bounded CRL nextUpdate wait expired")
        time.sleep(min(0.2, remaining))


def source(crl: tuple[Path, int, datetime, datetime]) -> tuple[Path, int]:
    return crl[0], crl[1]


def make_identity(openssl: str, work: Path):
    ca = authority.create_ca(openssl, work, ISSUER, "cadence")
    pair = authority.issue_identity(openssl, work, ca, ISSUER, "server", "cadence-service")
    key_profile = pair["key"]
    leaf_profile = pair["leaf"]
    key = key_profile["encoded"]
    leaf = leaf_profile["der"]
    require(isinstance(key, bytes) and isinstance(leaf, Path),
            "generated ML-DSA-65 server identity was malformed")
    key_profile["path"].unlink()
    return ca, mixed.Identity(ISSUER, ca, leaf, key)


def make_references(args, work: Path, identity, first, second, third):
    first_second = custody.state_directory(work, "ref-first-second")
    accepted_second = strict.accept(
        args, identity, ISSUER, first_second, source(first), bootstrap=True,
        refresh=(second[0], first[1]),
    )

    first_third = custody.state_directory(work, "ref-first-third")
    accepted_first_third = strict.accept(
        args, identity, ISSUER, first_third, source(first), bootstrap=True,
        refresh=(third[0], first[1]),
    )

    second_third = custody.state_directory(work, "ref-second-third")
    accepted_second_third = strict.accept(
        args, identity, ISSUER, second_third, source(second), bootstrap=True,
        refresh=(third[0], second[1]),
    )
    require(accepted_first_third == accepted_second_third,
            "equivalent CRL 3 refreshes produced different issuer records")

    initial_second_state = custody.state_directory(work, "ref-initial-second")
    initial_second = strict.accept(args, identity, ISSUER, initial_second_state, source(second), bootstrap=True)
    require(initial_second == accepted_second,
            "direct CRL 2 and CRL 1-to-2 refresh records differ")

    failed_state = custody.state_directory(work, "ref-expired-update")
    strict.accept(args, identity, ISSUER, failed_state, source(second), bootstrap=True)
    missing = work / "missing-expiry-reference.crl"
    require(not missing.exists(), "missing expiry reference unexpectedly exists")
    pending = strict.refuse_refresh(args, identity, failed_state, source(second), (missing, second[1]))
    strict.refuse_restart(args, identity, failed_state, source(second), pending)
    recovered = strict.accept(args, identity, ISSUER, failed_state, source(third))
    require(recovered == accepted_second_third,
            "strict recovery after an expired update did not match CRL 3")
    return accepted_second, accepted_first_third, initial_second, pending


def complete_tls(args, identity, info, *, retry: bool) -> None:
    strict.strict_armor(args, info[2], identity, ISSUER, retry)
    expected = f"{server.pass_line(identity.scheme, retry, 'A', 0)}\n".encode("ascii")
    service.check_worker(info[1], info[3], status=0, receipt=expected)


def verify_expiry_order(first, second, third, expired) -> None:
    require(first[1] < second[1] < third[1] < expired[1],
            "fixture CRL numbers are not strictly increasing")
    require(first[2] < second[2] < third[2] < expired[2],
            "fixture thisUpdate values are not nondecreasing")
    require(first[3] < second[3] < third[3],
            "fixture CRL nextUpdate values did not advance")
    first_validity = int((first[3] - first[2]).total_seconds() * 1000)
    second_validity = int((second[3] - second[2]).total_seconds() * 1000)
    third_validity = int((third[3] - third[2]).total_seconds() * 1000)
    require(first_validity < INTERVAL_MS and second_validity < INTERVAL_MS and
            third_validity > INTERVAL_MS, "fixture lifetimes do not bracket the refresh interval")
    require(expired[3] == second[3],
            "negative-control CRL nextUpdate did not match the expired current list")


def run_cadence(args, work: Path, identity, first, second, third, expired,
                accepted_second: bytes, accepted_third: bytes,
                initial_second: bytes, pending_expired: bytes) -> None:
    interval_ms = INTERVAL_MS
    fixed_refresh = work / "fixed-refresh.der"
    fixed_refresh.write_bytes(second[0].read_bytes())

    state_a = custody.state_directory(work, "cadence-held-pin")
    with ExitStack() as stack:
        require(time.time() < first[3].timestamp() - 2,
                "first proof did not start while CRL 1 was still current")
        signer_a = stack.enter_context(service.AdmissionControl.start(
            args, identity, state_a, source(first), 2,
            refresh=(fixed_refresh, first[1]), interval_ms=interval_ms,
        ))

        first_worker = service.start_worker(stack, args, signer_a, identity)
        complete_tls(args, identity, first_worker, retry=True)
        require(signer_a.result(timeout=8) == (1, service.SIGNED),
                "first proof did not trigger its successful CRL 2 refresh")
        require(custody.record_bytes(state_a) == accepted_second,
                "first proof did not durably install CRL 2")

        # The fixed path is read on the next expiry-driven refresh.
        fixed_refresh.write_bytes(third[0].read_bytes())

        state_b = custody.state_directory(work, "cadence-fresh-pin")
        state_c = custody.state_directory(work, "cadence-expired-update")
        fixed_expired = work / "expired-refresh.der"
        fixed_expired.write_bytes(expired[0].read_bytes())
        signer_b = stack.enter_context(service.AdmissionControl.start(
            args, identity, state_b, source(second), 1,
            refresh=(fixed_refresh, second[1]), interval_ms=interval_ms,
        ))
        signer_c = stack.enter_context(service.AdmissionControl.start(
            args, identity, state_c, source(second), 1,
            refresh=(fixed_expired, second[1]), interval_ms=interval_ms,
        ))
        require(custody.record_bytes(state_a) == accepted_second and
                custody.record_bytes(state_b) == initial_second and
                custody.record_bytes(state_c) == initial_second,
                "signers did not activate against the expected CRL 2 record")
        wait_until_epoch(second[3].timestamp() - PIN_MARGIN_SECONDS)
        worker2 = service.start_worker(stack, args, signer_a, identity)
        held2 = service.hold_worker(stack, args, worker2, identity, 1)
        pinned_before = second[3].timestamp() - time.time()
        require(0 < pinned_before <= PIN_MARGIN_SECONDS,
                "held selection did not pin shortly before CRL 2 expiry")

        # Both independent signers remain activated against CRL 2. One waits
        # for a fresh PIN; the other will reject an expired replacement.
        wait_until_epoch(second[3].timestamp() + 0.15, timeout=12)
        require(custody.record_bytes(state_a) == accepted_second and
                custody.record_bytes(state_b) == accepted_second and
                custody.record_bytes(state_c) == accepted_second,
                "a signer refreshed before any post-expiry proof or PIN")
        held2[0].release()
        batch.finish_retry(held2, identity, success=True)
        require(signer_a.result(timeout=8) == (2, service.SIGNED),
                "held HRR selection did not refresh expired CRL 2 before proof")
        outcomes_a = signer_a.finish(failed=False)
        require(outcomes_a == {1: service.SIGNED, 2: service.SIGNED},
                "held-pin signer did not return two exact signed outcomes")
        require(custody.record_bytes(state_a) == accepted_third,
                "held-pin expiry refresh did not install CRL 3")

        fresh = service.start_worker(stack, args, signer_b, identity)
        complete_tls(args, identity, fresh, retry=False)
        require(signer_b.result(timeout=8) == (1, service.SIGNED),
                "fresh PIN did not recover from expired CRL 2")
        require(signer_b.finish(failed=False) == {1: service.SIGNED},
                "fresh-PIN signer did not return its signed outcome")
        require(custody.record_bytes(state_b) == accepted_third,
                "fresh-PIN expiry refresh did not install CRL 3")

        invalid = service.start_worker(stack, args, signer_c, identity)
        service.no_authentication_flight(args, identity, invalid)
        require(signer_c.result(timeout=8) == (1, service.FAILED),
                "expired replacement did not fail its first proof")
        require(signer_c.finish(failed=True) == {1: service.FAILED},
                "expired-update signer did not return one failed outcome")

    saved = custody.record_bytes(state_c)
    require(saved == pending_expired,
            "late expired refresh did not retain its exact pending record")
    strict.refuse_restart(args, identity, state_c, source(second), saved)
    recovered = strict.accept(args, identity, ISSUER, state_c, source(third))
    require(recovered == accepted_third,
            "restart recovery after an expired update did not install CRL 3")

    print(
        f"PASS custody_service_cadence case=first_proof_refresh interval_ms={interval_ms} "
        f"crl2_record=accepted",
        flush=True,
    )
    print(
        f"PASS custody_service_cadence case=held_pin_expiry next_update={second[3].strftime('%Y-%m-%dT%H:%M:%SZ')} "
        f"pin_remaining_ms={int(pinned_before * 1000)} record=crl3",
        flush=True,
    )
    print(
        f"PASS custody_service_cadence case=fresh_pin next_update={second[3].strftime('%Y-%m-%dT%H:%M:%SZ')} "
        f"record=crl3 expired_update=failed restart=refused recovery=accepted",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("signer", "server", "armor"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--qemu")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["OPENSSL_CONF"] = os.devnull
    custody.version_checks(args.openssl, args.signer, args.server, args.armor, args.qemu, None)

    with tempfile.TemporaryDirectory(prefix="custody-service-cadence-", dir=custody.cache_directory()) as tmp:
        work = Path(tmp)
        ca, identity = make_identity(args.openssl, work)
        authority._configure_crl_ca(args.openssl, ca)

        base = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=2)
        number = authority.FIRST_CRL_NUMBER
        first = issue_crl(args.openssl, ca, work, "cadence-first", number,
                          base - timedelta(seconds=35), base + timedelta(seconds=18))
        second = issue_crl(args.openssl, ca, work, "cadence-second", number + 1,
                           base - timedelta(seconds=27), base + timedelta(seconds=26))
        third = issue_crl(args.openssl, ca, work, "cadence-third", number + 2,
                          base - timedelta(seconds=20), base + timedelta(days=2))
        expired = issue_crl(args.openssl, ca, work, "cadence-expired", number + 3,
                            base - timedelta(seconds=12), base + timedelta(seconds=26))
        verify_expiry_order(first, second, third, expired)
        ca["key"].unlink()

        accepted_second, accepted_third, initial_second, pending_expired = make_references(
            args, work, identity, first, second, third,
        )
        require(time.time() < first[3].timestamp() - 4,
                "CRL reference preparation exhausted the first-proof window")
        run_cadence(args, work, identity, first, second, third, expired,
                    accepted_second, accepted_third, initial_second, pending_expired)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL custody service cadence ({type(exc).__name__})", file=sys.stderr)
        raise SystemExit(1) from None
