#!/usr/bin/env python3
"""Exercise independent durable CRL scopes in the experimental mixed server.

    python3 -B tools/armor_mixed_crl_interop.py \
      --server .zig-cache/armor-mldsa-server [--openssl openssl]

All PKI, CRL state, logs, and loopback traffic are temporary under .zig-cache.
Private key inputs go to the server over stdin and are never printed.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import armor_mixed_interop as mixed
import armor_mldsa_crl_interop as crl
import armor_mldsa_issuer_interop as issuer
import armor_mldsa_server_interop as server
import armor_mldsa_sign_interop as pki
import armor_pq_interop as pq

PQ_SCHEME = "mldsa65"
ED_SCHEME = "ed25519"
ALGORITHMS = f"{PQ_SCHEME}:{ED_SCHEME}:{mixed.EC}"
PQ_FIRST_NUMBER = issuer.FIRST_CRL_NUMBER
ED_FIRST_NUMBER = (1 << 100) + 0x51
STATE_FILE = "issuer-crl-state"
STATE_PENDING_FLAG = 0x02
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
check = mixed.check


def server_args(
    executable: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    policy: str,
    count: int,
    action: str,
    pq_crl: tuple[Path, int],
    ed_crl: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    *,
    bootstrap: bool = False,
    refresh: tuple[str, Path, int] | None = None,
    state_flags: bool = True,
    initial_flags: bool = True,
    mixed_flag: bool = True,
) -> list[str]:
    args = [str(executable), PQ_SCHEME, action, str(pq_a.ca["der"]), str(pq_a.leaf)]
    if mixed_flag:
        args.extend(("--mixed", policy, str(ed_a.ca["der"]), str(ed_a.leaf), str(count)))
    if initial_flags:
        args.extend(("--pq-crl", str(pq_crl[0]), str(pq_crl[1])))
        args.extend(("--ed-crl", str(ed_crl[0]), str(ed_crl[1])))
    if state_flags:
        pq_flag = "--pq-bootstrap-crl-state" if bootstrap else "--pq-crl-state"
        ed_flag = "--ed-bootstrap-crl-state" if bootstrap else "--ed-crl-state"
        args.extend((pq_flag, str(pq_state), ed_flag, str(ed_state)))
    if refresh is not None:
        side, path, minimum = refresh
        args.extend((f"--{side}-refresh-crl", str(path), str(minimum)))
    return args


def key_input(pq_identity: mixed.Identity, ed_identity: mixed.Identity) -> bytes:
    return pq_identity.key + ed_identity.key


@contextlib.contextmanager
def mixed_server(
    executable: Path,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    policy: str,
    count: int,
    action: str,
    pq_crl: tuple[Path, int],
    ed_crl: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    *,
    bootstrap: bool = False,
    refresh: tuple[str, Path, int] | None = None,
):
    log = work / f"server-{policy}-{action}.log"
    args = server_args(
        executable, pq_a, ed_a, policy, count, action, pq_crl, ed_crl,
        pq_state, ed_state, bootstrap=bootstrap, refresh=refresh,
    )
    with log.open("wb") as output:
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
    try:
        check(process.stdin is not None, "mixed server stdin was unavailable")
        process.stdin.write(key_input(pq_a, ed_a))
        process.stdin.close()
        address = server.wait_listening(process, log)
        yield process, address, log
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


def state_record(path: Path) -> Path:
    return path / STATE_FILE


def make_state_dir(path: Path) -> None:
    path.mkdir(mode=0o700)
    path.chmod(0o700)


def clone_states(source_pq: Path, source_ed: Path, destination: Path) -> tuple[Path, Path]:
    destination.mkdir(mode=0o700)
    destination.chmod(0o700)
    pq_state = destination / "pq-state"
    ed_state = destination / "ed-state"
    make_state_dir(pq_state)
    make_state_dir(ed_state)
    for source, target in ((source_pq, pq_state), (source_ed, ed_state)):
        state_record(target).write_bytes(state_record(source).read_bytes())
        state_record(target).chmod(0o600)
    return pq_state, ed_state


def expected_startup_failure(
    executable: Path,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    policy: str,
    pq_crl: tuple[Path, int],
    ed_crl: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    expected: str,
    *,
    action: str = "stable",
    refresh: tuple[str, Path, int] | None = None,
    input_bytes: bytes | None = None,
    options: list[str] | None = None,
    state_flags: bool = True,
    initial_flags: bool = True,
    mixed_flag: bool = True,
) -> None:
    argv = server_args(
        executable, pq_a, ed_a, policy, 1, action, pq_crl, ed_crl, pq_state, ed_state,
        refresh=refresh, state_flags=state_flags, initial_flags=initial_flags,
        mixed_flag=mixed_flag,
    )
    if options is not None:
        argv = server_args(
            executable, pq_a, ed_a, policy, 1, action, pq_crl, ed_crl, pq_state, ed_state,
            state_flags=False, initial_flags=False, mixed_flag=mixed_flag,
        )
        argv.extend(options)
    try:
        result = subprocess.run(
            argv,
            input=key_input(pq_a, ed_a) if input_bytes is None else input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=3,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{expected}: invalid startup unexpectedly opened or retained a listener") from exc
    output = result.stdout
    # Match the complete diagnostic without copying unexpected server output
    # into a failure report from a process that consumed private key material.
    check(result.returncode == 1 and output == f"armor_mldsa_server: {expected}\n".encode(),
          f"expected startup refusal {expected}")


def serial(openssl: str, identity: mixed.Identity) -> int:
    value = pki.command(openssl, "x509", "-inform", "DER", "-in", identity.leaf, "-noout", "-serial")
    return int(value.decode("ascii").strip().split("=", 1)[1], 16)


def pem_leaf(openssl: str, work: Path, identity: mixed.Identity, name: str) -> dict[str, Path]:
    pem = work / f"{name}.pem"
    pki.command(openssl, "x509", "-inform", "DER", "-in", identity.leaf, "-out", pem)
    return {"pem": pem}


def make_issuers_and_identities(openssl: str, work: Path):
    pq_ca = issuer.p256_ca(openssl, work)
    issuer.configure_p256_crl_counter(openssl, pq_ca, PQ_FIRST_NUMBER)
    ed_ca = pki.create_ca(openssl, work, "mixed-ed-root", "/CN=Onyx mixed Ed25519 CRL issuer", with_ski=True)
    crl.configure_crl_ca(openssl, ed_ca, ED_FIRST_NUMBER)

    pq_a = mixed.identity(openssl, work, pq_ca, PQ_SCHEME, "mixed-pq-a")
    ed_a = mixed.identity(openssl, work, ed_ca, ED_SCHEME, "mixed-ed-a")
    pq_b = mixed.identity(openssl, work, pq_ca, PQ_SCHEME, "mixed-pq-b")
    ed_b = mixed.identity(openssl, work, ed_ca, ED_SCHEME, "mixed-ed-b")
    check(serial(openssl, pq_a) == serial(openssl, ed_a), "A leaf serials did not match across issuers")
    check(serial(openssl, pq_b) == serial(openssl, ed_b), "B leaf serials did not match across issuers")
    check(serial(openssl, pq_a) != serial(openssl, pq_b), "A/B leaf serials unexpectedly repeated")

    clean_pq = issuer.generate_p256_crl(openssl, pq_ca, work, "mixed-pq-clean", PQ_FIRST_NUMBER,
                                        has_revocations=False)
    clean_ed_info = crl.generate_crl(openssl, ed_ca, work, "mixed-ed-clean", verify_cert=ed_ca["cert"])
    clean_ed = (Path(clean_ed_info["der"]), int(clean_ed_info["number"]))
    check(clean_pq[1] != clean_ed[1], "issuer CRL counters were not distinct")

    crl.revoke_leaf(openssl, pq_ca, pem_leaf(openssl, work, pq_a, "mixed-pq-a"))
    crl.revoke_leaf(openssl, ed_ca, pem_leaf(openssl, work, ed_a, "mixed-ed-a"))
    updated_pq = issuer.generate_p256_crl(openssl, pq_ca, work, "mixed-pq-revoked-a", PQ_FIRST_NUMBER + 1,
                                          has_revocations=True)
    updated_ed_info = crl.generate_crl(openssl, ed_ca, work, "mixed-ed-revoked-a", verify_cert=ed_ca["cert"])
    updated_ed = (Path(updated_ed_info["der"]), int(updated_ed_info["number"]))
    check(updated_pq[1] == clean_pq[1] + 1 and updated_ed[1] == clean_ed[1] + 1,
          "issuer CRL counters did not advance independently by exactly one")
    check(updated_pq[1] != updated_ed[1], "updated issuer CRL counters were not distinct")
    return pq_a, ed_a, pq_b, ed_b, clean_pq, clean_ed, updated_pq, updated_ed


def successful_echoes(
    executable: Path,
    openssl: str,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
) -> None:
    for policy, selected in (("prefer-pq", pq_a), ("prefer-ed", ed_a)):
        with mixed_server(
            executable, work, pq_a, ed_a, policy, 2, "stable", clean_pq, clean_ed,
            pq_state, ed_state, bootstrap=policy == "prefer-pq",
        ) as (process, address, log):
            expected = []
            for retry in (False, True):
                expected.append(mixed.echo(openssl, work, address, selected, ALGORITHMS, retry,
                                           server.SUITES[0 if not retry else 1]))
            server.server_result(process, log, tuple(expected))


def check_refusal_trace(raw: bytes, *, hellos: int, server_hellos: int, label: str) -> None:
    client_hellos = mixed.trace.handshake_blocks(raw, b">>>", b"ClientHello")
    server_flights = mixed.trace.handshake_blocks(raw, b"<<<", b"ServerHello")
    check(len(client_hellos) == hellos and len(server_flights) == server_hellos,
          f"{label}: unexpected ClientHello/ServerHello counts",
          f"ClientHello={len(client_hellos)}, ServerHello={len(server_flights)}")
    if server_hellos == 1:
        body = mixed.trace.handshake_body(server_flights[0], 2)
        check(len(body) >= 34 and body[2:34] == HRR_RANDOM, f"{label}: missing exact HRR")
    check(not mixed.trace.handshake_blocks(raw, b"<<<", b"Certificate"),
          f"{label}: server sent a Certificate")
    check(not mixed.trace.handshake_blocks(raw, b"<<<", b"CertificateVerify"),
          f"{label}: server sent CertificateVerify")
    check(server.ECHO not in raw and b"CONNECTION ESTABLISHED" not in raw,
          f"{label}: server completed or echoed after refusal")


def revoked_handshake(
    executable: Path,
    openssl: str,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    policy: str,
    refresh: tuple[str, Path, int],
    expected: str,
    *,
    expected_hellos: int = 2,
) -> bytes:
    with mixed_server(
        executable, work, pq_a, ed_a, policy, 1, "revoke", clean_pq, clean_ed,
        pq_state, ed_state, refresh=refresh,
    ) as (process, address, log):
        client_log = work / f"client-refuse-{policy}-{expected}.log"
        trust = pq_a.ca["cert"] if policy == "prefer-pq" else ed_a.ca["cert"]
        args = server.openssl_client_args(openssl, address, trust, server.SUITES[0], True)
        with pq.process(client_log, *args, "-sigalgs", ALGORITHMS) as peer:
            check(peer.wait(timeout=20) != 0, "OpenSSL unexpectedly accepted revoked mixed identity",
                  client_log.read_text(encoding="ascii", errors="replace"))
        raw = client_log.read_bytes()
        mixed.check_offers(raw, ALGORITHMS, expected_hellos == 2)
        check_refusal_trace(raw, hellos=expected_hellos, server_hellos=expected_hellos - 1, label=expected)
        server.server_result(process, log, (f"armor_mldsa_server: {expected}",), 1)
    return raw


def state_failure_cases(
    executable: Path,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    base_pq: Path,
    base_ed: Path,
) -> int:
    cases = 0

    shared = work / "shared-state"
    shared.mkdir(mode=0o700)
    state_record(shared).write_bytes(state_record(base_pq).read_bytes())
    state_record(shared).chmod(0o600)
    expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                             shared, shared, "DirectoryBusy")
    cases += 1

    swapped_pq, swapped_ed = clone_states(base_ed, base_pq, work / "swapped")
    expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                             swapped_pq, swapped_ed, "CrlIssuerMismatch")
    cases += 1

    invalid_pq, invalid_ed = clone_states(base_pq, base_ed, work / "invalid")
    invalid_record = bytearray(state_record(invalid_pq).read_bytes())
    invalid_record[-1] ^= 0x80
    state_record(invalid_pq).write_bytes(invalid_record)
    state_record(invalid_pq).chmod(0o600)
    expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                             invalid_pq, invalid_ed, "InvalidEncoding")
    cases += 1

    busy_pq, busy_ed = clone_states(base_pq, base_ed, work / "busy")
    descriptor = os.open(busy_pq, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                                 busy_pq, busy_ed, "DirectoryBusy")
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    cases += 1

    unavailable = work / "unavailable-state"
    expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                             unavailable, base_ed, "PathMissing")
    cases += 1
    restricted_pq, restricted_ed = clone_states(base_pq, base_ed, work / "permissions")
    state_record(restricted_ed).chmod(0o640)
    expected_startup_failure(executable, work, pq_a, ed_a, "require-pq", clean_pq, clean_ed,
                             restricted_pq, restricted_ed, "InsecureRecord")
    cases += 1
    restricted_ed.chmod(0o750)
    expected_startup_failure(executable, work, pq_a, ed_a, "require-pq", clean_pq, clean_ed,
                             restricted_pq, restricted_ed, "InsecureDirectory")
    cases += 1
    return cases


def partial_config_cases(
    executable: Path,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
) -> int:
    cases = (
        ("both CRLs without states", ["--pq-crl", str(clean_pq[0]), str(clean_pq[1]),
                                      "--ed-crl", str(clean_ed[0]), str(clean_ed[1])], True),
        ("only one scoped CRL", ["--pq-crl", str(clean_pq[0]), str(clean_pq[1]),
                                 "--pq-crl-state", str(pq_state)], True),
        ("only one state", ["--pq-crl", str(clean_pq[0]), str(clean_pq[1]),
                            "--ed-crl", str(clean_ed[0]), str(clean_ed[1]),
                            "--pq-crl-state", str(pq_state)], True),
        ("scoped options without mixed mode", ["--pq-crl", str(clean_pq[0]), str(clean_pq[1]),
                                               "--ed-crl", str(clean_ed[0]), str(clean_ed[1]),
                                               "--pq-crl-state", str(pq_state),
                                               "--ed-crl-state", str(ed_state)], False),
    )
    for label, options, mixed_flag in cases:
        expected_startup_failure(executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                                 pq_state, ed_state, "InvalidArguments", options=options,
                                 mixed_flag=mixed_flag)
    return len(cases)


def recovery_case(
    executable: Path,
    openssl: str,
    work: Path,
    pq_b: mixed.Identity,
    ed_b: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    updated_pq: tuple[Path, int],
    updated_ed: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    target: str,
) -> None:
    pq_source = updated_pq if target == "pq" else clean_pq
    ed_source = updated_ed if target == "ed" else clean_ed
    selected = pq_b if target == "pq" else ed_b
    policy = "prefer-pq" if target == "pq" else "prefer-ed"
    with mixed_server(
        executable, work, pq_b, ed_b, policy, 1, "stable", pq_source, ed_source,
        pq_state, ed_state,
    ) as (process, address, log):
        expected = mixed.echo(openssl, work, address, selected, ALGORITHMS, True, server.SUITES[1], "A")
        server.server_result(process, log, (expected,))

    target_state = pq_state if target == "pq" else ed_state
    raw_state = state_record(target_state).read_bytes()
    check(raw_state[5] & STATE_PENDING_FLAG == 0, f"{target} recovery left CRL refresh pending")
    check(int.from_bytes(raw_state[6:26], "big") == (updated_pq if target == "pq" else updated_ed)[1],
          f"{target} recovery did not retain its advanced CRL floor")


def missing_refresh_floor_case(
    executable: Path,
    openssl: str,
    work: Path,
    pq_a: mixed.Identity,
    ed_a: mixed.Identity,
    pq_b: mixed.Identity,
    ed_b: mixed.Identity,
    clean_pq: tuple[Path, int],
    clean_ed: tuple[Path, int],
    updated_pq: tuple[Path, int],
    updated_ed: tuple[Path, int],
    pq_state: Path,
    ed_state: Path,
    target: str,
) -> bytes:
    target_source = updated_pq if target == "pq" else updated_ed
    target_state = pq_state if target == "pq" else ed_state
    sibling_state = ed_state if target == "pq" else pq_state
    sibling_before = state_record(sibling_state).read_bytes()
    missing_crl = work / f"{target}-missing-refresh.der"
    policy = "prefer-pq" if target == "pq" else "prefer-ed"

    refused = revoked_handshake(
        executable, openssl, work, pq_a, ed_a, clean_pq, clean_ed, pq_state, ed_state,
        policy, (target, missing_crl, target_source[1]), "FileNotFound", expected_hellos=1,
    )
    check_refusal_trace(refused, hellos=1, server_hellos=0, label=f"{target} missing CRL refresh")
    pending = state_record(target_state).read_bytes()
    check(pending[5] & STATE_PENDING_FLAG != 0 and
          int.from_bytes(pending[6:26], "big") >= target_source[1],
          f"{target} failed acquisition did not persist its pending floor")
    check(state_record(sibling_state).read_bytes() == sibling_before,
          f"{target} refresh modified the sibling CRL store")

    expected_startup_failure(executable, work, pq_a, ed_a, policy, clean_pq, clean_ed,
                             pq_state, ed_state, "CrlNumberTooLow")
    check(state_record(target_state).read_bytes() == pending and
          state_record(sibling_state).read_bytes() == sibling_before,
          f"{target} older-list refusal changed durable state")

    recovery_case(executable, openssl, work, pq_b, ed_b, clean_pq, clean_ed,
                  updated_pq, updated_ed, pq_state, ed_state, target)
    check(state_record(sibling_state).read_bytes() == sibling_before,
          f"{target} recovery changed the sibling CRL store")
    return state_record(target_state).read_bytes()


def version_check(openssl: str) -> str:
    output = pki.command(openssl, "version").decode("ascii", "replace").strip()
    token = mixed.trace.parse_openssl_version_token(output)
    check(token in ("3.5.9", "4.1.1"), "mixed CRL tests require OpenSSL 3.5.9 or 4.1.1", output)
    groups = pki.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    algorithms = pki.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check("X25519MLKEM768" in groups, "OpenSSL lacks X25519MLKEM768")
    check("ML-DSA-65" in algorithms and "ED25519" in algorithms,
          "OpenSSL lacks ML-DSA-65 or Ed25519")
    return output.splitlines()[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", required=True, type=Path, help="experimental Armor v2 server")
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    executable = args.server.resolve()
    check(executable.is_file() and os.access(executable, os.X_OK), "mixed server executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = server.cache_directory()
        print(version_check(openssl))
        with tempfile.TemporaryDirectory(prefix="armor-mixed-crl-", dir=cache) as temporary:
            work = Path(temporary)
            work.chmod(0o700)
            (pq_a, ed_a, pq_b, ed_b, clean_pq, clean_ed, updated_pq, updated_ed) = \
                make_issuers_and_identities(openssl, work)

            base_pq = work / "base-pq-state"
            base_ed = work / "base-ed-state"
            make_state_dir(base_pq)
            make_state_dir(base_ed)
            successful_echoes(executable, openssl, work, pq_a, ed_a, clean_pq, clean_ed, base_pq, base_ed)
            check(state_record(base_pq).is_file() and state_record(base_ed).is_file(),
                  "bootstrap did not create both issuer-bound state records")
            base_bytes = (state_record(base_pq).read_bytes(), state_record(base_ed).read_bytes())

            partial_count = partial_config_cases(
                executable, work, pq_a, ed_a, clean_pq, clean_ed, base_pq, base_ed,
            )
            state_count = state_failure_cases(
                executable, work, pq_a, ed_a, clean_pq, clean_ed, base_pq, base_ed,
            )

            # The plain listener permits a common issuer. Two independently
            # retained minima for the very same signing key are out of scope.
            same_ca = mixed.identity(openssl, work, pq_a.ca, ED_SCHEME, "mixed-common-ca")
            expected_startup_failure(
                executable, work, pq_a, same_ca, "prefer-pq", clean_pq, clean_pq,
                base_pq, base_ed, "MixedIssuerConflict",
            )

            bad_ed_key = bytearray(ed_a.key)
            bad_ed_key[16] ^= 0x80
            bad_input = pq_a.key + bytes(bad_ed_key)
            unused_state_pq, unused_state_ed = clone_states(base_pq, base_ed, work / "unused-invalid")
            expected_startup_failure(
                executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                unused_state_pq, unused_state_ed, "PublicKeyMismatch", input_bytes=bad_input,
            )

            no_refresh_pq, no_refresh_ed = clone_states(base_pq, base_ed, work / "missing-option")
            expected_startup_failure(
                executable, work, pq_a, ed_a, "prefer-pq", clean_pq, clean_ed,
                no_refresh_pq, no_refresh_ed, "InvalidArguments", action="revoke",
            )

            for target, policy, wrong_refresh in (
                ("pq", "prefer-pq", "ed"),
                ("ed", "prefer-ed", "pq"),
            ):
                target_pq, target_ed = clone_states(base_pq, base_ed, work / f"revoke-{target}")
                updated_source = updated_pq if wrong_refresh == "pq" else updated_ed
                before = (state_record(target_pq).read_bytes(), state_record(target_ed).read_bytes())
                revoked_handshake(
                    executable, openssl, work, pq_a, ed_a, clean_pq, clean_ed,
                    target_pq, target_ed, policy,
                    (wrong_refresh, updated_source[0], updated_source[1]),
                    "MixedRefreshTargetMismatch", expected_hellos=1,
                )
                check((state_record(target_pq).read_bytes(), state_record(target_ed).read_bytes()) == before,
                      f"{target} wrong-target refusal modified a CRL state store")

            for target, policy, crl_side, updated in (
                ("pq", "prefer-pq", "pq", updated_pq),
                ("ed", "prefer-ed", "ed", updated_ed),
            ):
                target_pq, target_ed = clone_states(base_pq, base_ed, work / f"targeted-{target}")
                sibling = target_ed if target == "pq" else target_pq
                sibling_before = state_record(sibling).read_bytes()
                revoked_handshake(
                    executable, openssl, work, pq_a, ed_a, clean_pq, clean_ed,
                    target_pq, target_ed, policy, (crl_side, updated[0], updated[1]),
                    "WithdrawnCredential",
                )
                check(state_record(sibling).read_bytes() == sibling_before,
                      f"{target} revoke changed the sibling durable store")
                withdrawn_target_state = state_record(target_pq if target == "pq" else target_ed).read_bytes()

                expected_startup_failure(
                    executable, work, pq_a, ed_a, policy, clean_pq, clean_ed,
                    target_pq, target_ed, "CrlNumberTooLow",
                )
                expected_startup_failure(
                    executable, work, pq_a, ed_a, policy,
                    updated_pq if target == "pq" else clean_pq,
                    updated_ed if target == "ed" else clean_ed,
                    target_pq, target_ed, "WithdrawnCredential",
                )

                pending_pq, pending_ed = clone_states(base_pq, base_ed, work / f"recovery-{target}")
                recovered_target_state = missing_refresh_floor_case(
                    executable, openssl, work, pq_a, ed_a, pq_b, ed_b,
                    clean_pq, clean_ed, updated_pq, updated_ed,
                    pending_pq, pending_ed, target,
                )
                check(withdrawn_target_state == recovered_target_state,
                      f"{target} targeted withdrawal differs from independent recovery state")

            check((state_record(base_pq).read_bytes(), state_record(base_ed).read_bytes()) == base_bytes,
                  "scoped test cases changed the baseline issuer state stores")
            print(
                "PASS mixed durable CRLs: matching A/B serials, distinct P-256/Ed25519 counters, "
                "direct and HRR echoes for both identities, target-scoped revocation, pending-floor "
                f"restart recovery, {partial_count} partial configurations, and {state_count} store failures"
            )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
        sys.exit(f"FAIL mixed CRL interop: {exc}")
