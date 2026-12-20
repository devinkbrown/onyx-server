#!/usr/bin/env python3
"""Exercise Armor ECH against an independent OpenSSL 4 peer.

    OPENSSL_CONF=/dev/null python3 -B tools/armor_ech_interop.py /path/to/armor \
        --openssl /path/to/openssl-4/apps/openssl

The harness uses loopback only. All keys and certificates are generated in a
private, disposable directory below this repository's .zig-cache. It prints
no private-key or credential material.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from armor_pq_interop import (
    address,
    authority,
    check,
    check_diagnostic,
    check_session_json,
    leaf,
    process,
    run,
    run_json,
    SUITES,
    until,
)
import armor_mldsa_client_interop as mldsa_trace

ROOT = Path(__file__).resolve().parents[1]
GROUP = "X25519MLKEM768"
GROUP_ID = 4588
GROUPS = {
    GROUP: GROUP_ID,
    "SecP256r1MLKEM768": 0x11EB,
}
PUBLIC_NAME = "cover.example.test"
PRIVATE_NAME = "localhost"
ECHO = b"armor-ech-interop-echo\n"
HPKE_SUITES = (
    ("0x20,1,1", "AES-128-GCM"),
    ("0x20,1,3", "ChaCha20-Poly1305"),
)
SIGNATURES = {
    "ED25519": ("ed25519", 0x0807),
    "ML-DSA-65": ("mldsa65", 0x0905),
}


def validate_single_ech_config_list(raw: bytes, label: str) -> int:
    check(len(raw) >= 7, f"{label} ECHConfigList is truncated")
    list_length = int.from_bytes(raw[0:2], "big")
    version = int.from_bytes(raw[2:4], "big")
    entry_length = int.from_bytes(raw[4:6], "big")
    check(list_length == len(raw) - 2, f"{label} ECHConfigList length did not match its bytes")
    check(version == 0xFE0D, f"{label} ECHConfig version was not 0xfe0d", f"version=0x{version:04x}")
    check(entry_length == len(raw) - 6, f"{label} ECHConfig entry length did not match its bytes")
    return raw[6]


def openssl_ech_config(ssl: str, work: Path, suite: str, stem: str) -> tuple[Path, Path, str, int]:
    """Create a server ECH key and an OpenSSL s_client config-list value."""
    pem = work / f"{stem}.ech.pem"
    run(ssl, "ech", "-public_name", PUBLIC_NAME, "-suite", suite, "-out", pem)
    text = pem.read_text(encoding="ascii")
    match = re.search(
        r"-----BEGIN ECHCONFIG-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END ECHCONFIG-----",
        text,
    )
    check(match is not None, "OpenSSL did not write one ECHCONFIG PEM block")
    encoded = "".join(match.group(1).split())
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise RuntimeError("OpenSSL wrote malformed ECHCONFIG base64") from exc
    check(bool(raw), "OpenSSL wrote an empty ECH configuration")
    config_id = validate_single_ech_config_list(raw, stem)
    raw_path = work / f"{stem}.ech.bin"
    raw_path.write_bytes(raw)
    return pem, raw_path, base64.b64encode(raw).decode("ascii"), config_id


def unique_openssl_ech_config(ssl: str, work: Path, suite: str, stem: str,
                              used_ids: set[int]) -> tuple[Path, Path, bytes, int]:
    for attempt in range(1, 9):
        name = f"{stem}-{attempt}"
        pem, raw_path, _config_list, config_id = openssl_ech_config(ssl, work, suite, name)
        if config_id not in used_ids:
            raw = raw_path.read_bytes()
            used_ids.add(config_id)
            return pem, raw_path, raw, config_id
    raise RuntimeError(f"OpenSSL generated a colliding ECH config ID for {stem} in 8 attempts")


def named_leaf(ssl: str, work: Path, algorithm: str, issuer, stem: str,
               hostname: str, additional_names: tuple[str, ...] = ()) -> tuple[Path, Path]:
    cert, key, csr, ext = (work / f"{stem}.{suffix}" for suffix in ("pem", "key", "csr", "ext"))
    names = ",".join(f"DNS:{name}" for name in (hostname, *additional_names))
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={names}\n",
        encoding="ascii",
    )
    run(ssl, "genpkey", "-algorithm", algorithm, "-out", key)
    run(ssl, "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={hostname}")
    run(ssl, "x509", "-req", "-in", csr, "-CA", issuer[0], "-CAkey", issuer[1],
        "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", cert)
    return cert, key


def armor_client_case(armor: Path, ssl: str, work: Path, identity, issuer, scheme: str,
                      signature_id: int, hpke_suite: str, hpke_name: str, shares: str,
                      group: str, group_id: int) -> None:
    cert, _key = identity
    server_ech, raw_config, _config_list, _config_id = openssl_ech_config(
        ssl, work, hpke_suite, f"openssl-{scheme}-{hpke_name}"
    )
    addr = address()
    server_log = work / f"openssl-server-{scheme}-{hpke_name}-{shares}.log"
    with process(
        server_log,
        ssl,
        "s_server",
        "-accept",
        addr,
        "-www",
        "-tls1_3",
        "-cert",
        cert,
        "-key",
        identity[1],
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        server_ech,
        "-naccept",
        "2",
    ) as server:
        until(server, server_log, b"ACCEPT")
        args = (
            armor,
            "s_client",
            "-connect",
            addr,
            "-servername",
            PRIVATE_NAME,
            "-name",
            PRIVATE_NAME,
            "-CAfile",
            issuer[0],
            "-groups",
            group,
            "-alpn",
            "irc",
            "-ech",
            raw_config,
            "-initial-shares",
            shares,
        )
        proof_flags = ("-require-mldsa", "-require-mldsa-issuers") if scheme == "mldsa65" else ()
        run(*args, *proof_flags, "-brief", expect=("Verify return code: 0 (ok)",))
        report = run_json(*args, *proof_flags, "-json")

    # Reuse the PQ interop checker for the common native TLS/X.509 report
    # contract, then assert all ECH- and case-specific fields on the source.
    cipher = report.get("cipher")
    check(type(cipher) is dict and cipher.get("name") in SUITES,
          "unexpected negotiated TLS 1.3 cipher", repr(cipher))
    check_session_json(
        report,
        scheme,
        cipher["name"],
        group,
        group_id,
        alpn="irc",
        ech_accepted=True,
        hello_retry_request=shares == "0",
    )
    check(report.get("proof_source") == "x509", "ECH peer did not use trusted X.509 proof", repr(report))
    check(report.get("ech_accepted") is True, "Armor did not report ECH accepted", repr(report))
    check(report.get("alpn") == "irc", "Armor did not negotiate ALPN irc", repr(report))
    check(report.get("hello_retry_request") is (shares == "0"),
          "unexpected direct/HRR result", repr(report))
    signature = report.get("peer_signature")
    check(type(signature) is dict and (signature.get("name"), signature.get("id")) ==
          (scheme, signature_id), "wrong peer proof ID", repr(signature))
    certificate = report.get("certificate")
    check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [signature_id],
          "wrong X.509 issuer signature ID", repr(certificate))
    group_report = report.get("group")
    check(type(group_report) is dict and (group_report.get("name"), group_report.get("id")) == (group, group_id),
          "wrong negotiated ECH group", repr(group_report))
    check(report.get("resumed") is False, "ECH interop unexpectedly resumed a session", repr(report))
    print(f"PASS Armor client ECH {scheme}, {hpke_name}, {'HRR' if shares == '0' else 'direct'}")


def reverse_echo(armor: Path, ssl: str, work: Path, identity, issuer, config: Path,
                 config_key: Path, config_list: str, server_group: str, groups: str, label: str) -> None:
    addr = address()
    server_log = work / f"armor-server-{label}.log"
    client_log = work / f"openssl-client-{label}.log"
    with process(
        server_log,
        armor,
        "s_server",
        "-accept",
        addr,
        "-cert",
        identity[0],
        "-key",
        identity[1],
        "-groups",
        server_group,
        "-alpn",
        "irc",
        "-ech-config",
        config,
        "-ech-key",
        config_key,
        "-naccept",
        "1",
    ) as server:
        until(server, server_log, b"ACCEPT")
        with process(
            client_log,
            ssl,
            "s_client",
            "-connect",
            addr,
            "-servername",
            PRIVATE_NAME,
            "-verify_hostname",
            PRIVATE_NAME,
            "-verify_return_error",
            "-CAfile",
            issuer[0],
            "-groups",
            groups,
            "-alpn",
            "irc",
            "-ech_config_list",
            config_list,
            "-tls1_3",
            "-brief",
            interactive=True,
        ) as client:
            check(client.stdin is not None, "OpenSSL client stdin was not opened")
            client.stdin.write(ECHO)
            client.stdin.flush()
            until(client, client_log, ECHO)
            client.stdin.close()
            check(client.wait(timeout=8) == 0, "OpenSSL ECH client failed", client_log.read_text(errors="replace"))

    client_text = client_log.read_text(errors="replace")
    server_text = server_log.read_text(errors="replace")
    check("Verification: OK" in client_text and f"Verified peername: {PRIVATE_NAME}" in client_text,
          "OpenSSL did not verify the pinned Armor server hostname", client_text)
    check(ECHO.decode("ascii").rstrip() in client_text,
          "OpenSSL did not receive the echo", client_text)
    check("Negotiated TLS1.3 group: " + server_group in client_text,
          "OpenSSL did not negotiate the exact hybrid group", client_text)
    check(re.search(r"(?m)^ECH\s*:\s*accepted\s*$", server_text) is not None,
          "Armor did not log an exact ECH accepted result", server_text)
    check("ECH       : not accepted" not in server_text,
          "Armor logged ECH as not accepted", server_text)
    check(f"DONE echoed {len(ECHO)} bytes" in server_text and f"ALPN      : irc" in server_text and
          f"Group     : {server_group}" in server_text,
          "Armor did not finish a trusted hybrid irc echo", server_text)
    print(f"PASS OpenSSL client ECH, pinned {PRIVATE_NAME}, hybrid irc echo ({label})")


def server_name_value(data: bytes) -> bytes:
    check(len(data) >= 5, "OpenSSL trace had a truncated outer SNI extension")
    list_length = int.from_bytes(data[0:2], "big")
    name_type = data[2]
    name_length = int.from_bytes(data[3:5], "big")
    check(list_length == len(data) - 2 and name_type == 0 and name_length == len(data) - 5,
          "OpenSSL trace had a malformed outer SNI name list")
    return data[5:]


def check_outer_ech_trace(trace: bytes, expected_ids: list[int], label: str) -> None:
    hellos = mldsa_trace.handshake_blocks(trace, b"<<<", b"ClientHello")
    check(len(hellos) == len(expected_ids),
          f"{label}: OpenSSL trace ClientHello count was wrong",
          f"expected={len(expected_ids)}, actual={len(hellos)}")
    private_name_bytes = PRIVATE_NAME.encode("ascii").lower()
    for index, (message, expected_id) in enumerate(zip(hellos, expected_ids, strict=True), start=1):
        check(private_name_bytes not in message.lower(),
              f"{label}: private DNS bytes appeared in ClientHello {index}")
        extensions = mldsa_trace.parse_client_hello_extensions(
            mldsa_trace.handshake_body(message, 1)
        )
        check(0 in extensions and server_name_value(extensions[0]) == PUBLIC_NAME.encode("ascii"),
              f"{label}: ClientHello {index} did not carry the exact cover SNI")
        ech = extensions.get(0xFE0D)
        check(ech is not None and len(ech) > 5 and ech[0] == 0 and ech[5] == expected_id,
              f"{label}: ClientHello {index} had wrong outer ECH type/config ID",
              f"expected_id={expected_id}")


def check_retry_encrypted_extensions(trace: bytes, expected_raw: bytes,
                                     positions: list[int], label: str) -> None:
    messages = mldsa_trace.handshake_blocks(trace, b">>>", b"EncryptedExtensions")
    check(messages and all(-len(messages) <= position < len(messages) for position in positions),
          f"{label}: OpenSSL trace did not include the requested EncryptedExtensions")
    for position in positions:
        extensions = mldsa_trace.parse_extension_vector(
            mldsa_trace.handshake_body(messages[position], 8)
        )
        retry = extensions.get(0xFE0D)
        check(retry is not None and retry == expected_raw,
              f"{label}: peer EncryptedExtensions did not carry the exact new retry config")
        validate_single_ech_config_list(retry, f"{label} retry_configs")


def check_no_retry_encrypted_extensions(trace: bytes, label: str) -> None:
    messages = mldsa_trace.handshake_blocks(trace, b">>>", b"EncryptedExtensions")
    check(len(messages) == 1,
          f"{label}: expected one EncryptedExtensions message",
          f"actual={len(messages)}")
    extensions = mldsa_trace.parse_extension_vector(
        mldsa_trace.handshake_body(messages[0], 8)
    )
    check(0xFE0D not in extensions,
          f"{label}: no-retry listener sent an ECH retry extension")


def armor_ech_args(armor: Path, addr: str, issuer, raw_config: Path, group: str,
                   shares: str) -> tuple:
    return (
        armor,
        "s_client",
        "-connect",
        addr,
        "-servername",
        PRIVATE_NAME,
        "-name",
        PRIVATE_NAME,
        "-CAfile",
        issuer[0],
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech",
        raw_config,
        "-initial-shares",
        shares,
    )


def check_rotation_session(report, group: str, group_id: int, shares: str) -> None:
    cipher = report.get("cipher")
    check(type(cipher) is dict and cipher.get("name") in SUITES,
          "unexpected negotiated TLS 1.3 cipher in ECH rotation", repr(cipher))
    check_session_json(report, "mldsa65", cipher["name"], group, group_id,
                       alpn="irc", ech_accepted=True, hello_retry_request=shares == "0")
    check(report.get("proof_source") == "x509", "rotation peer did not use trusted X.509 proof", repr(report))
    signature = report.get("peer_signature")
    check(type(signature) is dict and (signature.get("name"), signature.get("id")) == ("mldsa65", 0x0905),
          "rotation peer did not use the ML-DSA-65 proof", repr(signature))
    certificate = report.get("certificate")
    check(type(certificate) is dict and certificate.get("issuer_signature_ids") == [0x0905],
          "rotation peer did not use the ML-DSA-65 issuer", repr(certificate))
    check(report.get("alpn") == "irc" and report.get("resumed") is False,
          "rotation session ALPN or resumption policy was wrong", repr(report))


def capture_ech_retry(args: tuple, expected_raw: bytes, label: str) -> bytes:
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30, text=True)
    check(result.returncode == 1, f"{label}: stale ECH client did not exit 1",
          result.stdout + result.stderr)
    rejection = "ECH       : rejected by server; aborted with ech_required (inner name not verified)"
    lines = result.stdout.splitlines()
    check(lines.count(rejection) == 1,
          f"{label}: expected exactly one anchored ECH rejection line", result.stdout)
    retry_lines = [line for line in lines if line.startswith("retry_configs:")]
    check(len(retry_lines) == 1 and len(re.findall(r"(?m)^retry_configs:", result.stdout)) == 1,
          f"{label}: expected exactly one retry_configs line", result.stdout)
    match = re.fullmatch(r"retry_configs: ([A-Za-z0-9+/]+={0,2})", retry_lines[0])
    check(match is not None, f"{label}: retry_configs was not one strict base64 value", retry_lines[0])
    check("Verify return code:" not in result.stdout and "Protocol  : TLSv1.3" not in result.stdout and
          "ALPN      :" not in result.stdout,
          f"{label}: rejected ECH unexpectedly reported a verified session", result.stdout)
    try:
        raw = base64.b64decode(match.group(1), validate=True)
    except ValueError as exc:
        raise RuntimeError(f"{label}: retry_configs was not strict base64") from exc
    check(raw == expected_raw, f"{label}: peer retry_configs did not match the new single-config list")
    check(PRIVATE_NAME not in result.stdout and PRIVATE_NAME not in result.stderr,
          f"{label}: rejected ECH output exposed the private name")
    return raw


def capture_identity_failure(args: tuple, label: str) -> None:
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30, text=True)
    output = result.stdout + result.stderr
    check(result.returncode == 1, f"{label}: expected an explicit client failure", output)
    check("retry_configs:" not in output,
          f"{label}: client output exposed retry_configs after identity failure", output)
    check("Verify return code:" not in output and "Protocol  : TLSv1.3" not in output and
          "ALPN      :" not in output,
          f"{label}: identity failure unexpectedly reported a verified session", output)
    check(PRIVATE_NAME not in output,
          f"{label}: identity failure output exposed the private name")


def stale_config_rejection(armor: Path, ssl: str, work: Path, issuer, group: str) -> None:
    cert, key = named_leaf(ssl, work, "ED25519", issuer, "legacy-cover-leaf", PUBLIC_NAME)
    stale_config, stale_key = work / "stale.ech", work / "stale.ech.key"
    run(armor, "ech-gen", "-public-name", PUBLIC_NAME, "-config-out", stale_config,
        "-key-out", stale_key)
    live_ech, _raw_config, _config_list, _config_id = openssl_ech_config(
        ssl, work, HPKE_SUITES[0][0], "live-rejection"
    )

    addr = address()
    server_log = work / "openssl-stale-server.log"
    with process(
        server_log,
        ssl,
        "s_server",
        "-accept",
        addr,
        "-www",
        "-tls1_3",
        "-cert",
        cert,
        "-key",
        key,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        live_ech,
    ) as server:
        until(server, server_log, b"ACCEPT")
        result = subprocess.run(
            (
                str(armor),
                "s_client",
                "-connect",
                addr,
                "-servername",
                "private.example.test",
                "-name",
                "private.example.test",
                "-CAfile",
                str(issuer[0]),
                "-groups",
                group,
                "-alpn",
                "irc",
                "-ech",
                str(stale_config),
                "-json",
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            text=True,
        )
        check_diagnostic(result, expected=("handshake", "ech"))
        until(server, server_log, b"SSL alert number 121")
    server_text = server_log.read_text(errors="replace")
    check(re.search(r"(?m)^.*SSL alert number 121\s*$", server_text) is not None,
          "OpenSSL did not receive the actual ECH-required alert 121", server_text)
    check("CONNECTION ESTABLISHED" not in server_text,
          "stale ECH config unexpectedly established a connection", server_text)
    print("PASS stale ECH config rejected with handshake/ech and TLS alert 121")


def ech_config_rotation(armor: Path, ssl: str, work: Path, identity, issuer,
                        group: str, group_id: int) -> tuple[int, int, int]:
    work.mkdir(parents=True, exist_ok=True)
    used_ids: set[int] = set()
    old_pem, old_raw_path, _old_raw, old_id = unique_openssl_ech_config(
        ssl, work, HPKE_SUITES[0][0], "rotation-old", used_ids)
    new_pem, new_raw_path, new_raw, new_id = unique_openssl_ech_config(
        ssl, work, HPKE_SUITES[0][0], "rotation-new", used_ids)
    _unknown_pem, unknown_raw_path, _unknown_raw, unknown_id = unique_openssl_ech_config(
        ssl, work, HPKE_SUITES[0][0], "rotation-unknown", used_ids)
    check(len({old_id, new_id, unknown_id}) == 3,
          "ECH rotation configs did not have distinct IDs")

    old_only = work / "old-only"
    old_only.mkdir()
    shutil.copyfile(old_pem, old_only / "old.ech.pem")
    check([path.name for path in old_only.iterdir()] == ["old.ech.pem"],
          "OpenSSL old-only directory contains something other than the old PEM")
    check(old_raw_path.parent != old_only and new_raw_path.parent != old_only and
          unknown_raw_path.parent != old_only,
          "generated ECHConfigList bytes were placed inside old-only")

    cover_cert, cover_key = named_leaf(ssl, work, "ML-DSA-65", issuer,
                                       "rotation-cover-leaf", PUBLIC_NAME)
    private_cert, private_key = identity
    proof_flags = ("-require-mldsa", "-require-mldsa-issuers")
    accepted_hrr = 0
    retry_responses = 0
    explicit_retry_connections = 0
    overlap_expected_ids: list[int] = []
    overlap_trace = work / "ech-overlap-msg.trace"
    overlap_log = work / "ech-overlap-server.log"
    addr = address()
    with process(
        overlap_log,
        ssl,
        "s_server",
        "-accept",
        addr,
        "-www",
        "-tls1_3",
        "-cert",
        cover_cert,
        "-key",
        cover_key,
        "-cert2",
        private_cert,
        "-key2",
        private_key,
        "-servername",
        PRIVATE_NAME,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        new_pem,
        "-ech_noretry_dir",
        old_only,
        "-msg",
        "-msgfile",
        overlap_trace,
    ) as server:
        until(server, overlap_log, b"ACCEPT")
        for label, raw_config, config_id in (("old", old_raw_path, old_id),
                                             ("new", new_raw_path, new_id)):
            for shares in ("1", "0"):
                args = armor_ech_args(armor, addr, issuer, raw_config, group, shares)
                report = run_json(*args, *proof_flags, "-json")
                check_rotation_session(report, group, group_id, shares)
                overlap_expected_ids.append(config_id)
                if shares == "0":
                    overlap_expected_ids.append(config_id)
                    accepted_hrr += 1
                print(f"PASS OpenSSL ECH overlap accepts {label} config, {'HRR' if shares == '0' else 'direct'}")

        unknown_args = armor_ech_args(armor, addr, issuer, unknown_raw_path, group, "1")
        capture_ech_retry((*unknown_args, *proof_flags, "-brief"), new_raw,
                          "unknown config during overlap")
        retry_responses += 1
        overlap_expected_ids.append(unknown_id)
        print("PASS unknown overlap config receives exactly the new retry list")

    check_outer_ech_trace(overlap_trace.read_bytes(), overlap_expected_ids, "overlap listener")
    check_retry_encrypted_extensions(overlap_trace.read_bytes(), new_raw, [-1],
                                     "unknown config during overlap")

    rotation_trace = work / "ech-post-rotation-msg.trace"
    rotation_log = work / "ech-post-rotation-server.log"
    new_only_addr = address()
    post_rotation_expected_ids = [old_id, old_id, new_id]
    with process(
        rotation_log,
        ssl,
        "s_server",
        "-accept",
        new_only_addr,
        "-www",
        "-tls1_3",
        "-cert",
        cover_cert,
        "-key",
        cover_key,
        "-cert2",
        private_cert,
        "-key2",
        private_key,
        "-servername",
        PRIVATE_NAME,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        new_pem,
        "-msg",
        "-msgfile",
        rotation_trace,
    ) as server:
        until(server, rotation_log, b"ACCEPT")
        stale_args = armor_ech_args(armor, new_only_addr, issuer, old_raw_path, group, "1")
        stale_json = subprocess.run(
            (*stale_args, *proof_flags, "-json"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            text=True,
        )
        check_diagnostic(stale_json, expected=("handshake", "ech"))
        retry_responses += 1
        until(server, rotation_log, b"SSL alert number 121")

        retry_raw = capture_ech_retry((*stale_args, *proof_flags, "-brief"), new_raw,
                                      "post-rotation old config")
        retry_responses += 1
        until(server, rotation_log, b"SSL alert number 121")
        fresh_config = work / "peer-retry-config.ech"
        fresh_config.write_bytes(retry_raw)
        check(fresh_config.read_bytes() == new_raw,
              "bytes written from peer retry_configs changed on disk")

        fresh_args = armor_ech_args(armor, new_only_addr, issuer, fresh_config, group, "1")
        fresh_report = run_json(*fresh_args, *proof_flags, "-json")
        check_rotation_session(fresh_report, group, group_id, "1")
        explicit_retry_connections += 1

    rotation_text = rotation_log.read_text(errors="replace")
    alert_count = len(re.findall(r"(?m)^.*SSL alert number 121\s*$", rotation_text))
    check(alert_count >= 2, "post-rotation peer did not log TLS alert 121 for both stale probes",
          rotation_text)
    check_outer_ech_trace(rotation_trace.read_bytes(), post_rotation_expected_ids,
                          "post-rotation listener")
    check_retry_encrypted_extensions(rotation_trace.read_bytes(), new_raw, [0, 1],
                                     "post-rotation stale probes")
    print("PASS valid-cover control with PRIVATE_NAME: stale retry and explicit replacement accepted")

    wrong_cover_trace = work / "ech-wrong-cover-msg.trace"
    wrong_cover_log = work / "ech-wrong-cover-server.log"
    wrong_cover_addr = address()
    with process(
        wrong_cover_log,
        ssl,
        "s_server",
        "-accept",
        wrong_cover_addr,
        "-www",
        "-tls1_3",
        "-cert",
        private_cert,
        "-key",
        private_key,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_key",
        new_pem,
        "-msg",
        "-msgfile",
        wrong_cover_trace,
    ) as server:
        until(server, wrong_cover_log, b"ACCEPT")
        wrong_cover_args = armor_ech_args(armor, wrong_cover_addr, issuer, old_raw_path, group, "1")
        identity_json = subprocess.run(
            (*wrong_cover_args, *proof_flags, "-json"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            text=True,
        )
        check_diagnostic(identity_json, expected=("verification", "identity"))
        retry_responses += 1

        capture_identity_failure((*wrong_cover_args, *proof_flags, "-brief"),
                                 "wrong-cover stale ECH config")
        retry_responses += 1

    check_outer_ech_trace(wrong_cover_trace.read_bytes(), [old_id, old_id], "wrong-cover listener")
    check_retry_encrypted_extensions(wrong_cover_trace.read_bytes(), new_raw, [0, 1],
                                     "wrong-cover identity failures")
    print("PASS wrong-cover stale config: identity failure with retry extension sent, no session or reconnect")

    no_retry_dir = work / "new-only-no-retry"
    no_retry_dir.mkdir()
    shutil.copyfile(new_pem, no_retry_dir / "new.ech.pem")
    no_retry_trace = work / "ech-no-retry-msg.trace"
    no_retry_log = work / "ech-no-retry-server.log"
    no_retry_addr = address()
    with process(
        no_retry_log,
        ssl,
        "s_server",
        "-accept",
        no_retry_addr,
        "-www",
        "-tls1_3",
        "-cert",
        private_cert,
        "-key",
        private_key,
        "-groups",
        group,
        "-alpn",
        "irc",
        "-ech_noretry_dir",
        no_retry_dir,
        "-msg",
        "-msgfile",
        no_retry_trace,
    ) as server:
        until(server, no_retry_log, b"ACCEPT")
        no_retry_args = armor_ech_args(armor, no_retry_addr, issuer, old_raw_path, group, "1")
        no_retry_result = subprocess.run(
            (*no_retry_args, *proof_flags, "-json"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            text=True,
        )
        check_diagnostic(no_retry_result, expected=("verification", "identity"))
    check_outer_ech_trace(no_retry_trace.read_bytes(), [old_id], "new-only no-retry listener")
    check_no_retry_encrypted_extensions(no_retry_trace.read_bytes(), "new-only no-retry listener")
    print("PASS old config against new-only private default: ECH refused without retry material or verified session")
    return accepted_hrr, retry_responses, explicit_retry_connections


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--group", choices=tuple(GROUPS), default=GROUP)
    args = parser.parse_args()
    armor = args.armor.resolve()
    ssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl
    version = run(ssl, "version").strip()
    check(version.startswith("OpenSSL 4."), "ECH harness requires the supplied OpenSSL 4 binary", version)
    group, group_id = args.group, GROUPS[args.group]
    print(version)
    run(ssl, "list", "-tls-signature-algorithms", expect=("mldsa65",))
    run(ssl, "list", "-all-tls-groups", expect=(group,))

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="armor-ech-interop-", dir=cache) as temp:
        work = Path(temp)
        identities = {}
        for algorithm, (scheme, signature_id) in SIGNATURES.items():
            issuer = authority(ssl, work, algorithm)
            identity = leaf(ssl, work, algorithm, issuer)
            identities[scheme] = (identity, issuer, signature_id)
        for scheme, (identity, issuer, signature_id) in identities.items():
            for hpke_suite, hpke_name in HPKE_SUITES:
                for shares in ("1", "0"):
                    armor_client_case(armor, ssl, work, identity, issuer, scheme, signature_id,
                                      hpke_suite, hpke_name, shares, group, group_id)

        identity, issuer, _signature_id = identities["ed25519"]
        armor_config, armor_key = work / "armor.ech", work / "armor.ech.key"
        run(armor, "ech-gen", "-public-name", PUBLIC_NAME, "-config-out", armor_config,
            "-key-out", armor_key)
        config_list = base64.b64encode(armor_config.read_bytes()).decode("ascii")
        reverse_echo(armor, ssl, work, identity, issuer, armor_config, armor_key,
                     config_list, group, group, "hybrid-direct")
        reverse_echo(armor, ssl, work, identity, issuer, armor_config, armor_key,
                     config_list, group, "X25519:" + group, "hybrid-HRR-capable")

        stale_config_rejection(armor, ssl, work, identities["ed25519"][1], group)

        rotation_identity, rotation_issuer, _signature_id = identities["mldsa65"]
        accepted_hrr, retry_responses, explicit_retry_connections = ech_config_rotation(
            armor,
            ssl,
            work / f"rotation-{group}",
            rotation_identity,
            rotation_issuer,
            group,
            group_id,
        )
        print(f"ECH rotation counts: accepted HRR handshakes={accepted_hrr}; "
              f"new-connection retry responses={retry_responses}; "
              f"explicit fresh retry-config connections={explicit_retry_connections}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"FAIL Armor ECH TLS interop: {exc}")
