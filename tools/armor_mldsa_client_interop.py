#!/usr/bin/env python3
"""Accept the next-major Armor TLS 1.3 ML-DSA client signer.

    GOCACHE=$PWD/.zig-cache/rmap-bogo/gocache python3 -B \
      tools/armor_mldsa_client_interop.py \
      --client .zig-cache/rmap-v2/current-client-Debug \
      --go .zig-cache/rmap-bogo/go/bin/go [--openssl openssl]

All traffic is on loopback. Disposable client and server credentials, logs,
and the standalone Go mTLS peer stay in a private temporary directory under
.zig-cache. The client's seed-only PKCS#8 is sent only on stdin and is never
printed or placed in command arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import armor_go_pq_interop as go_peer
import armor_mldsa_sign_interop as mldsa
import armor_pq_interop as pq

ROOT = Path(__file__).resolve().parents[1]
GO_SOURCE = Path(__file__).with_name("armor_go_mldsa_mtls.go")
SCHEMES = ("mldsa44", "mldsa65", "mldsa87")
SCHEME_IDS = {"mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906}
GROUP = "X25519MLKEM768"
GROUP_ID = 0x11EC
CLIENT_SIGALGS_ALL = "mldsa44:mldsa65:mldsa87:ed25519"
CLIENT_SIGALGS_PQ = "mldsa44:mldsa65:mldsa87"
SUITES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)
ECHO = b"armor-mldsa-client-echo\n"
REVERSED_ECHO = ECHO[:-1][::-1] + b"\n"
HEX_LINE_RE = re.compile(rb"^\s*([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s*$")


def check(condition: bool, reason: str, detail: str = "") -> None:
    pq.check(condition, reason, detail)


def client_result(
    executable: Path,
    scheme: str,
    addr: str,
    initial_shares: int,
    server_root_der: Path,
    client_root_der: Path,
    client_leaf_der: Path,
    seed_only_key: bytes,
    *,
    success: bool,
    expected_error: str | None = None,
    crl: tuple[Path, int] | None = None,
    refresh_crl: tuple[Path, int] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    args = [
        str(executable), scheme, addr, str(initial_shares),
        str(server_root_der), str(client_root_der), str(client_leaf_der),
    ]
    if crl is not None:
        args.extend(("--crl", str(crl[0]), str(crl[1])))
    if refresh_crl is not None:
        args.extend(("--refresh-crl", str(refresh_crl[0]), str(refresh_crl[1])))
    try:
        result = subprocess.run(
            tuple(args),
            input=seed_only_key,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Armor ML-DSA client did not complete its bounded loopback case") from exc
    if len(seed_only_key) >= 54:
        seed_hex = seed_only_key[-32:].hex().encode("ascii")
        check(seed_hex not in result.stdout.lower() and seed_hex not in result.stderr.lower(),
              "Armor client exposed seed material in its output")
    if success:
        marker = (f"PASS scheme={scheme} hrr={'true' if initial_shares == 0 else 'false'} "
                  f"echoed={len(ECHO)}")
        if refresh_crl is not None:
            marker += " crl_refresh=true"
        expected = f"{marker}\n".encode("ascii")
        check(result.returncode == 0 and result.stdout == expected and result.stderr == b"",
              "Armor client did not return its exact verified echo marker",
              (result.stdout + result.stderr).decode("utf-8", "replace"))
    else:
        expected_stderr = (f"armor_mldsa_client: {expected_error}\n".encode("ascii")
                           if expected_error is not None else None)
        check(result.returncode == 1 and result.stdout == b"" and
              re.fullmatch(rb"armor_mldsa_client: [A-Za-z][A-Za-z0-9]*\n", result.stderr) is not None and
              (expected_stderr is None or result.stderr == expected_stderr),
              "Armor client did not return one sanitized typed refusal",
              (result.stdout + result.stderr).decode("utf-8", "replace"))
    return result


def address_from_log(proc: subprocess.Popen, log: Path) -> str:
    output = log.read_bytes()
    match = re.search(rb"(?m)^LISTENING (127\.0\.0\.1:[0-9]+)\n", output)
    if match is not None:
        return match.group(1).decode("ascii")
    deadline = time.monotonic() + 12
    while match is None:
        check(proc.poll() is None and time.monotonic() < deadline,
              "mTLS server did not open a loopback listener", output.decode("ascii", "replace"))
        time.sleep(0.02)
        output = log.read_bytes()
        match = re.search(rb"(?m)^LISTENING (127\.0\.0\.1:[0-9]+)\n", output)
    return match.group(1).decode("ascii")


def openssl_server_args(
    ssl_bin: str,
    addr: str,
    server_identity: tuple[Path, Path],
    client_root: Path | None,
    suite: str,
    *,
    request_client: bool,
    client_sigalgs: str | None = None,
) -> tuple[str, ...]:
    cert, key = server_identity
    args = [
        ssl_bin, "s_server", "-accept", addr, "-cert", str(cert), "-key", str(key),
        "-tls1_3", "-groups", GROUP, "-alpn", "irc", "-ciphersuites", suite,
        "-naccept", "1", "-num_tickets", "1", "-msg", "-rev",
    ]
    if request_client:
        check(client_root is not None, "requested client verification needs a CA bundle")
        args.extend((
            "-Verify", "1", "-verify_return_error", "-verify_hostname", "client.armor.test",
            "-CAfile", str(client_root),
        ))
    if client_sigalgs is not None:
        args.extend(("-client_sigalgs", client_sigalgs))
    return tuple(args)


def handshake_blocks(raw: bytes, direction: bytes, label: bytes) -> list[bytes]:
    lines = raw.splitlines()
    blocks: list[bytes] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.match(
            rb"^(<<<|>>>) TLS 1\.3, Handshake \[length ([0-9a-fA-F]+)\], ([^\r\n]+)$", line,
        )
        if match is None or match.group(1) != direction or match.group(3).strip() != label:
            index += 1
            continue
        index += 1
        data = bytearray()
        while index < len(lines):
            line = lines[index]
            if line.startswith((b"<<< ", b">>> ")):
                break
            hex_match = HEX_LINE_RE.fullmatch(line)
            if hex_match is not None:
                data.extend(bytes.fromhex(hex_match.group(1).decode("ascii")))
                index += 1
                continue
            if not line.strip():
                index += 1
                continue
            if data:
                break
            index += 1
        blocks.append(bytes(data))
    return blocks


def handshake_header_positions(raw: bytes, direction: bytes, label: bytes) -> list[int]:
    pattern = re.compile(
        rb"(?m)^" + re.escape(direction) +
        rb" TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], " + re.escape(label) + rb"\r?$",
    )
    return [match.start() for match in pattern.finditer(raw)]


def inner_content_blocks(raw: bytes, direction: bytes) -> list[tuple[int, bytes]]:
    pattern = re.compile(
        rb"^" + re.escape(direction) +
        rb" TLS 1\.3, InnerContent \[length ([0-9a-fA-F]+)\]$",
    )
    lines = raw.splitlines(keepends=True)
    blocks: list[tuple[int, bytes]] = []
    offset = 0
    index = 0
    while index < len(lines):
        line = lines[index].rstrip(b"\r\n")
        match = pattern.fullmatch(line)
        if match is None:
            offset += len(lines[index])
            index += 1
            continue
        start = offset
        expected_length = int(match.group(1), 16)
        index += 1
        offset += len(lines[index - 1])
        content = bytearray()
        while index < len(lines):
            line = lines[index].rstrip(b"\r\n")
            if line.startswith((b"<<< ", b">>> ")):
                break
            hex_match = HEX_LINE_RE.fullmatch(line)
            if hex_match is not None:
                content.extend(bytes.fromhex(hex_match.group(1).decode("ascii")))
                offset += len(lines[index])
                index += 1
                continue
            if not line.strip():
                offset += len(lines[index])
                index += 1
                continue
            if content:
                break
            offset += len(lines[index])
            index += 1
        if len(content) == expected_length:
            blocks.append((start, bytes(content)))
    return blocks


def handshake_body(data: bytes, message_type: int) -> bytes:
    if len(data) >= 4 and data[0] == message_type:
        declared = int.from_bytes(data[1:4], "big")
        check(declared == len(data) - 4,
              "OpenSSL message dump length did not match its TLS handshake header")
        return data[4:]
    return data


def parse_new_session_ticket(body: bytes) -> tuple[int, bytes]:
    check(len(body) >= 11, "OpenSSL NewSessionTicket body was truncated")
    lifetime = int.from_bytes(body[0:4], "big")
    pos = 8
    nonce_length = body[pos]
    pos += 1
    check(pos + nonce_length + 2 <= len(body),
          "OpenSSL NewSessionTicket nonce or ticket length was truncated")
    pos += nonce_length
    ticket_length = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    check(ticket_length > 0 and pos + ticket_length + 2 <= len(body),
          "OpenSSL NewSessionTicket did not contain a complete nonempty ticket")
    ticket = body[pos:pos + ticket_length]
    pos += ticket_length
    extensions_length = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    check(extensions_length == len(body) - pos,
          "OpenSSL NewSessionTicket extensions were malformed")
    check(0 < lifetime <= 604800,
          "OpenSSL NewSessionTicket lifetime was outside the valid positive range",
          str(lifetime))
    return lifetime, ticket


def check_new_session_ticket_trace(
    raw: bytes,
    *,
    hrr: bool,
    expected_ticket_count: int,
) -> tuple[int, int | None, int | None]:
    server_finished = handshake_header_positions(raw, b">>>", b"Finished")
    client_finished = handshake_header_positions(raw, b"<<<", b"Finished")
    ticket_headers = handshake_header_positions(raw, b">>>", b"NewSessionTicket")
    incoming_application = [position for position, content_type in inner_content_blocks(raw, b"<<<")
                            if content_type == b"\x17"]
    check(expected_ticket_count in (0, 1), "unsupported OpenSSL ticket-count expectation")
    check(len(server_finished) == 1 and len(client_finished) == 1,
          "OpenSSL trace did not show a completed client/server handshake",
          f"server Finished={len(server_finished)}, client Finished={len(client_finished)}, "
          f"NewSessionTicket={len(ticket_headers)}")
    check(incoming_application,
          "OpenSSL trace did not show the client TLS 1.3 application-data request",
          f"InnerContent-application={len(incoming_application)}")
    client_hellos = handshake_blocks(raw, b"<<<", b"ClientHello")
    expected_hellos = 2 if hrr else 1
    check(len(client_hellos) == expected_hellos,
          "OpenSSL ClientHello count did not prove the requested direct/HRR path",
          f"expected={expected_hellos}, actual={len(client_hellos)}")
    check(len(ticket_headers) == expected_ticket_count,
          "OpenSSL NewSessionTicket count did not match the version-specific expectation",
          f"expected={expected_ticket_count}, actual={len(ticket_headers)}")
    tickets = handshake_blocks(raw, b">>>", b"NewSessionTicket")
    check(len(tickets) == expected_ticket_count,
          "OpenSSL ticket count and parseable message count differed",
          f"expected={expected_ticket_count}, headers={len(ticket_headers)}, bodies={len(tickets)}")
    if expected_ticket_count == 0:
        check_no_psk_client_hellos(raw, hrr=hrr)
        return 0, None, None
    check(client_finished[0] < ticket_headers[0] < incoming_application[0],
          "OpenSSL NewSessionTicket was not sent after client Finished and before the verified reversal request")
    lifetime, ticket = parse_new_session_ticket(handshake_body(tickets[0], 4))
    return 1, lifetime, len(ticket)


def check_new_session_ticket_parser_controls() -> None:
    valid = (
        (1).to_bytes(4, "big") + (0).to_bytes(4, "big") + b"\x00" +
        (1).to_bytes(2, "big") + b"\xa5" + (0).to_bytes(2, "big")
    )
    lifetime, ticket = parse_new_session_ticket(valid)
    check(lifetime == 1 and ticket == b"\xa5",
          "NewSessionTicket parser rejected its minimal valid control")
    malformed = (b"", valid[:-1],
                 (1).to_bytes(4, "big") + (0).to_bytes(4, "big") + b"\x00" +
                 (0).to_bytes(2, "big") + (0).to_bytes(2, "big"))
    for control in malformed:
        try:
            parse_new_session_ticket(control)
        except RuntimeError as exc:
            check(str(exc).startswith("OpenSSL NewSessionTicket"),
                  "NewSessionTicket malformed-input control failed for an unrelated reason", str(exc))
        else:
            raise RuntimeError("NewSessionTicket parser accepted a malformed or empty control")


def certificate_from_tls13_body(body: bytes) -> list[bytes]:
    check(bool(body), "OpenSSL emitted an empty TLS Certificate message")
    context_len = body[0]
    pos = 1 + context_len
    check(pos + 3 <= len(body), "OpenSSL Certificate context was truncated")
    list_len = int.from_bytes(body[pos:pos + 3], "big")
    pos += 3
    end = pos + list_len
    check(end == len(body), "OpenSSL Certificate list length was malformed")
    certificates: list[bytes] = []
    while pos < end:
        check(pos + 3 <= end, "OpenSSL Certificate entry length was truncated")
        cert_len = int.from_bytes(body[pos:pos + 3], "big")
        pos += 3
        check(cert_len > 0 and pos + cert_len + 2 <= end,
              "OpenSSL Certificate entry was malformed")
        certificates.append(body[pos:pos + cert_len])
        pos += cert_len
        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2 + ext_len
        check(pos <= end, "OpenSSL Certificate entry extensions were truncated")
    return certificates


def check_client_flight(
    raw: bytes,
    scheme: str,
    expected_leaf: Path,
    hrr: bool,
) -> None:
    # As an OpenSSL server, inbound client messages are shown with <<<.
    certificates = handshake_blocks(raw, b"<<<", b"Certificate")
    verify_messages = handshake_blocks(raw, b"<<<", b"CertificateVerify")
    check(len(certificates) == 1 and len(verify_messages) == 1,
          "OpenSSL did not capture exactly one incoming client Certificate and CertificateVerify")
    leaf_entries = certificate_from_tls13_body(handshake_body(certificates[0], 11))
    check(len(leaf_entries) == 1 and leaf_entries[0] == expected_leaf.read_bytes(),
          "OpenSSL received a different client leaf or chain")
    verify_body = handshake_body(verify_messages[0], 15)
    check(len(verify_body) >= 4, "OpenSSL client CertificateVerify body was truncated")
    signature_scheme = int.from_bytes(verify_body[0:2], "big")
    signature_len = int.from_bytes(verify_body[2:4], "big")
    check(signature_scheme == SCHEME_IDS[scheme] and signature_len > 0 and
          len(verify_body) == 4 + signature_len,
          "OpenSSL observed a different client CertificateVerify scheme")
    check_certificate_request(raw, scheme_id=SCHEME_IDS[scheme], ed25519_issuer=True)
    check_server_certificate_verify(raw, 0x0905)

    client_hellos = len(handshake_blocks(raw, b"<<<", b"ClientHello"))
    server_hellos = len(handshake_blocks(raw, b">>>", b"ServerHello"))
    expected_count = 2 if hrr else 1
    check(client_hellos == expected_count and server_hellos == expected_count,
          "OpenSSL message counts did not prove the requested direct/HRR flight",
          f"ClientHello={client_hellos}, ServerHello={server_hellos}")


def parse_extension_vector(data: bytes) -> dict[int, bytes]:
    check(len(data) >= 2, "OpenSSL extension list length was truncated")
    extension_length = int.from_bytes(data[:2], "big")
    pos = 2
    end = pos + extension_length
    check(end == len(data), "OpenSSL extension list length was malformed")
    parsed: dict[int, bytes] = {}
    while pos < end:
        check(pos + 4 <= end, "OpenSSL extension header was truncated")
        extension_type = int.from_bytes(data[pos:pos + 2], "big")
        data_length = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4
        check(pos + data_length <= end and extension_type not in parsed,
              "OpenSSL extensions were truncated or duplicated")
        parsed[extension_type] = data[pos:pos + data_length]
        pos += data_length
    return parsed


def parse_extension_list(body: bytes) -> dict[int, bytes]:
    check(body, "OpenSSL handshake extension body was empty")
    context_len = body[0]
    pos = 1 + context_len
    check(pos + 2 <= len(body), "OpenSSL extension list length was truncated")
    return parse_extension_vector(body[pos:])


def parse_client_hello_extensions(body: bytes) -> dict[int, bytes]:
    check(len(body) >= 35, "OpenSSL ClientHello body was truncated")
    pos = 34  # legacy_version and random
    session_id_length = body[pos]
    pos += 1
    check(pos + session_id_length + 2 <= len(body), "OpenSSL ClientHello session ID was truncated")
    pos += session_id_length
    cipher_suites_length = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    check(cipher_suites_length > 0 and cipher_suites_length % 2 == 0 and
          pos + cipher_suites_length + 1 <= len(body),
          "OpenSSL ClientHello cipher suite vector was malformed")
    pos += cipher_suites_length
    compression_methods_length = body[pos]
    pos += 1
    check(compression_methods_length > 0 and pos + compression_methods_length + 2 <= len(body),
          "OpenSSL ClientHello compression methods were malformed")
    pos += compression_methods_length
    return parse_extension_vector(body[pos:])


def check_no_psk_client_hellos(raw: bytes, *, hrr: bool) -> None:
    hellos = handshake_blocks(raw, b"<<<", b"ClientHello")
    expected = 2 if hrr else 1
    check(len(hellos) == expected,
          "OpenSSL ClientHello count did not match the requested direct/HRR path",
          f"expected={expected}, actual={len(hellos)}")
    for index, message in enumerate(hellos, start=1):
        extensions = parse_client_hello_extensions(handshake_body(message, 1))
        check(45 not in extensions and 41 not in extensions,
              "OpenSSL 4.1.1 omitted a ticket despite ClientHello PSK extensions",
              f"ClientHello {index}: psk_key_exchange_modes={45 in extensions}, "
              f"pre_shared_key={41 in extensions}")


def parse_signature_scheme_list(extension_data: bytes) -> tuple[int, ...]:
    check(len(extension_data) >= 2, "signature scheme list was truncated")
    length = int.from_bytes(extension_data[:2], "big")
    check(length == len(extension_data) - 2 and length > 0 and length % 2 == 0,
          "signature scheme list framing was invalid")
    return tuple(int.from_bytes(extension_data[index:index + 2], "big")
                 for index in range(2, len(extension_data), 2))


def check_certificate_request(raw: bytes, *, scheme_id: int, ed25519_issuer: bool) -> None:
    requests = handshake_blocks(raw, b">>>", b"CertificateRequest")
    check(len(requests) == 1, "OpenSSL did not emit exactly one CertificateRequest")
    extensions = parse_extension_list(handshake_body(requests[0], 13))
    check(13 in extensions, "CertificateRequest omitted signature_algorithms")
    proof_algorithms = parse_signature_scheme_list(extensions[13])
    check(0x0905 in proof_algorithms and scheme_id in proof_algorithms,
          "CertificateRequest did not offer ML-DSA-65 and the expected client proof scheme",
          repr(proof_algorithms))
    cert_algorithms = parse_signature_scheme_list(extensions.get(50, extensions[13]))
    check((0x0807 in cert_algorithms) is ed25519_issuer,
          "CertificateRequest signature_algorithms_cert did not match the issuer expectation",
          repr(cert_algorithms))


def check_server_certificate_verify(raw: bytes, expected_scheme: int) -> None:
    messages = handshake_blocks(raw, b">>>", b"CertificateVerify")
    check(len(messages) == 1, "OpenSSL trace did not show exactly one outgoing server CertificateVerify")
    body = handshake_body(messages[0], 15)
    check(len(body) >= 4, "OpenSSL outgoing server CertificateVerify was truncated")
    scheme = int.from_bytes(body[:2], "big")
    signature_length = int.from_bytes(body[2:4], "big")
    check(scheme == expected_scheme and signature_length > 0 and len(body) == 4 + signature_length,
          "OpenSSL server CertificateVerify used an unexpected signature scheme",
          f"expected=0x{expected_scheme:04x}, actual=0x{scheme:04x}")


def check_no_client_identity_flight(raw: bytes, label: str) -> None:
    certificates = handshake_blocks(raw, b"<<<", b"Certificate")
    client_entries: list[bytes] = []
    for message in certificates:
        client_entries.extend(certificate_from_tls13_body(handshake_body(message, 11)))
    check(not client_entries and not handshake_blocks(raw, b"<<<", b"CertificateVerify"),
          f"{label} transmitted a client leaf or CertificateVerify")


def check_request_trace(raw: bytes, *, hrr: bool, request: bool) -> None:
    client_hellos = len(handshake_blocks(raw, b"<<<", b"ClientHello"))
    server_hellos = len(handshake_blocks(raw, b">>>", b"ServerHello"))
    requests = len(handshake_blocks(raw, b">>>", b"CertificateRequest"))
    expected_count = 2 if hrr else 1
    check(client_hellos == expected_count and server_hellos == expected_count and
          requests == int(request),
          "OpenSSL trace did not prove the expected ClientHello, ServerHello and CertificateRequest flow",
          f"ClientHello={client_hellos}, ServerHello={server_hellos}, CertificateRequest={requests}")


def check_no_identity_rejects_positive_trace(raw: bytes) -> None:
    try:
        check_no_client_identity_flight(raw, "positive-trace negative control")
    except RuntimeError as exc:
        check(str(exc).startswith(
            "positive-trace negative control transmitted a client leaf or CertificateVerify"
        ), "no-identity parser failed for an unrelated reason", str(exc))
        return
    raise RuntimeError("no-client-identity parser accepted a trace with an actual credential exchange")


def run_openssl_case(
    client: Path,
    ssl_bin: str,
    work: Path,
    suite: str,
    scheme: str,
    hrr: bool,
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    client_root_der: Path,
    client_root_cert: Path,
    client_identity: dict[str, object],
    expected_ticket_count: int,
) -> tuple[int, int | None, int | None]:
    key = client_identity["key"]
    leaf = client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"openssl-{scheme}-{suite}-{hrr}.server.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *openssl_server_args(
            ssl_bin, addr, server_identity, client_root_cert, suite,
            request_client=True, client_sigalgs=CLIENT_SIGALGS_ALL,
        ),
    ) as server:
        pq.until(server, server_log, b"ACCEPT")
        client_result(
            client, scheme, addr, 0 if hrr else 1,
            server_root_der, client_root_der, leaf["der"], key["encoded"], success=True,
        )
        check(server.wait(timeout=15) == 0,
              "OpenSSL s_server did not finish the client echo", server_log.read_text(errors="replace"))
    trace = server_log.read_bytes()
    check_client_flight(trace, scheme, leaf["der"], hrr)
    ticket_count, ticket_lifetime, ticket_length = check_new_session_ticket_trace(
        trace, hrr=hrr, expected_ticket_count=expected_ticket_count,
    )
    check_no_identity_rejects_positive_trace(trace)
    return ticket_count, ticket_lifetime, ticket_length


def openssl_no_request_case(
    client: Path,
    ssl_bin: str,
    work: Path,
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    client_root_der: Path,
    client_identity: dict[str, object],
) -> None:
    key, leaf = client_identity["key"], client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / "openssl-no-client-request.server.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *openssl_server_args(
            ssl_bin, addr, server_identity, None, SUITES[0], request_client=False,
        ),
    ) as server:
        pq.until(server, server_log, b"ACCEPT")
        client_result(
            client, "mldsa65", addr, 1, server_root_der, client_root_der,
            leaf["der"], key["encoded"], success=False,
            expected_error="BadHandshake",
        )
        check(server.wait(timeout=15) == 0,
              "OpenSSL server without CertificateRequest did not finish the refusal",
              server_log.read_text(errors="replace"))
    output = server_log.read_bytes()
    check_request_trace(output, hrr=False, request=False)
    check_server_certificate_verify(output, 0x0905)
    check_no_client_identity_flight(output, "no-request case")
    check(b"armor-mldsa-client-echo" not in output,
          "no-request refusal reached application data")


def openssl_wrong_client_ca_case(
    client: Path,
    ssl_bin: str,
    work: Path,
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    client_root_der: Path,
    wrong_client_root: Path,
    client_identity: dict[str, object],
) -> None:
    key, leaf = client_identity["key"], client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / "openssl-wrong-client-ca.server.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *openssl_server_args(
            ssl_bin, addr, server_identity, wrong_client_root, SUITES[0],
            request_client=True, client_sigalgs=CLIENT_SIGALGS_ALL,
        ),
    ) as server:
        pq.until(server, server_log, b"ACCEPT")
        result = client_result(
            client, "mldsa65", addr, 1, server_root_der, client_root_der,
            leaf["der"], key["encoded"], success=False,
            expected_error="BadCertificate",
        )
        check(b"PASS " not in result.stdout, "untrusted client identity produced a PASS marker")
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL wrong-client-CA refusal did not finish") from exc
    trace = server_log.read_bytes()
    output = trace.lower()
    check_request_trace(trace, hrr=False, request=True)
    check_certificate_request(trace, scheme_id=0x0905, ed25519_issuer=True)
    check_server_certificate_verify(trace, 0x0905)
    check_no_client_identity_flight(trace, "wrong client CA case")
    check(any(term in output for term in (
        b"peer did not return a certificate", b"certificate required", b"no suitable certificate",
        b"certificate verify failed", b"unknown ca",
        b"alert handshake failure", b"ssl alert number 40",
    )), "OpenSSL did not report the expected client identity refusal",
          server_log.read_text(errors="replace"))
    check(b"armor-mldsa-client-echo" not in output,
          "wrong client CA case reached application data")


def openssl_incompatible_issuer_case(
    client: Path,
    ssl_bin: str,
    work: Path,
    server_identity: tuple[Path, Path],
    server_root_der: Path,
    client_root_der: Path,
    client_root_cert: Path,
    client_identity: dict[str, object],
) -> None:
    key, leaf = client_identity["key"], client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / "openssl-proof-only-client-sigalgs.server.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *openssl_server_args(
            ssl_bin, addr, server_identity, client_root_cert, SUITES[0],
            request_client=True, client_sigalgs=CLIENT_SIGALGS_PQ,
        ),
    ) as server:
        pq.until(server, server_log, b"ACCEPT")
        client_result(
            client, "mldsa65", addr, 1, server_root_der, client_root_der,
            leaf["der"], key["encoded"], success=False,
            expected_error="UnsupportedSignatureScheme",
        )
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL proof-only issuer refusal did not finish") from exc
    trace = server_log.read_bytes()
    output = trace.lower()
    check_request_trace(trace, hrr=False, request=True)
    check_certificate_request(trace, scheme_id=0x0905, ed25519_issuer=False)
    check_server_certificate_verify(trace, 0x0905)
    check_no_client_identity_flight(trace, "proof-only issuer case")
    check(any(term in output for term in (
        b"peer did not return a certificate", b"certificate required", b"no suitable certificate",
        b"alert handshake failure", b"ssl alert number 40",
    )), "OpenSSL did not reject the incompatible client issuer", server_log.read_text(errors="replace"))
    check(b"armor-mldsa-client-echo" not in output,
          "proof-only issuer refusal reached application data")


def openssl_wrong_server_proof_case(
    client: Path,
    ssl_bin: str,
    work: Path,
    wrong_server_identity: tuple[Path, Path],
    server_root_der: Path,
    client_root_der: Path,
    client_root_cert: Path,
    client_identity: dict[str, object],
) -> None:
    key, leaf = client_identity["key"], client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / "openssl-wrong-server-proof.server.log"
    addr = pq.address()
    with pq.process(
        server_log,
        *openssl_server_args(
            ssl_bin, addr, wrong_server_identity, client_root_cert, SUITES[0],
            request_client=True, client_sigalgs=CLIENT_SIGALGS_ALL,
        ),
    ) as server:
        pq.until(server, server_log, b"ACCEPT")
        client_result(
            client, "mldsa65", addr, 1, server_root_der, client_root_der,
            leaf["der"], key["encoded"], success=False,
            expected_error="UnsupportedSignatureScheme",
        )
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("OpenSSL wrong-server-proof refusal did not finish") from exc
    trace = server_log.read_bytes()
    output = trace.lower()
    check_request_trace(trace, hrr=False, request=True)
    check_certificate_request(trace, scheme_id=0x0905, ed25519_issuer=True)
    check_server_certificate_verify(trace, 0x0904)
    check_no_client_identity_flight(trace, "wrong server proof case")
    check(b"armor-mldsa-client-echo" not in output,
          "wrong server proof case reached application data")


def read_json_report(log: Path) -> dict:
    lines = [line for line in log.read_text(encoding="utf-8", errors="replace").splitlines()
             if line.startswith("{")]
    check(len(lines) == 1, "Go mTLS server did not emit exactly one JSON report",
          log.read_text(errors="replace"))
    try:
        value = json.loads(lines[0])
    except json.JSONDecodeError as exc:
        raise RuntimeError("Go mTLS server report was malformed") from exc
    check(type(value) is dict, "Go mTLS report was not an object", repr(value))
    return value


def check_go_report(value: dict, hrr: bool) -> None:
    check(value.get("role") == "server" and value.get("version") == 0x0304 and
          value.get("handshake_complete") is True and value.get("did_resume") is False,
          "Go mTLS peer did not complete an unresumed TLS 1.3 handshake", repr(value))
    check(value.get("cipher_suite") in (0x1301, 0x1302, 0x1303),
          "Go mTLS peer selected an unexpected TLS 1.3 cipher", repr(value))
    check(value.get("curve_id") == GROUP_ID,
          "Go mTLS peer did not select X25519MLKEM768", repr(value))
    check((value.get("alpn"), value.get("server_name"), value.get("hello_retry_request")) ==
          ("irc", "localhost", hrr),
          "Go mTLS peer observed wrong ALPN, SNI or HRR state", repr(value))
    check(value.get("peer_certificate_count") == 1 and value.get("verified_chain_count") == 1 and
          value.get("peer_certificate_matches") is True and value.get("peer_hostname_verified") is True,
          "Go mTLS peer did not verify the exact client certificate and name", repr(value))
    check(value.get("echo_verified") is True, "Go mTLS peer did not complete the reversal echo", repr(value))


def run_go_case(
    client: Path,
    go_peer_binary: Path,
    work: Path,
    scheme: str,
    hrr: bool,
    client_ca: dict[str, Path],
    client_identity: dict[str, object],
) -> None:
    key, leaf = client_identity["key"], client_identity["leaf"]
    assert isinstance(key, dict) and isinstance(leaf, dict)
    server_log = work / f"go-mtls-{scheme}-{hrr}.server.log"
    server_root_der = work / f"go-mtls-{scheme}-{hrr}.server-root.der"
    with pq.process(
        server_log,
        str(go_peer_binary), "server", "127.0.0.1:0", str(server_root_der),
        str(client_ca["cert"]), str(leaf["der"]), str(hrr).lower(),
    ) as server:
        addr = address_from_log(server, server_log)
        check(server_root_der.is_file(), "Go mTLS server did not export its disposable server root")
        client_result(
            client, scheme, addr, 0 if hrr else 1,
            server_root_der, client_ca["der"], leaf["der"], key["encoded"], success=True,
        )
        check(server.wait(timeout=15) == 0,
              "Go mTLS peer did not finish the verified client echo", server_log.read_text(errors="replace"))
    check_go_report(read_json_report(server_log), hrr)


def make_credentials(
    openssl: str,
    work: Path,
) -> tuple[
    dict[str, Path], dict[str, dict[str, object]], dict[str, Path],
    tuple[Path, Path], tuple[Path, Path], Path,
]:
    client_ca = mldsa.create_ca(openssl, work, "client-ed25519-root", "/CN=Onyx Armor ML-DSA Client CA")
    client_identities: dict[str, dict[str, object]] = {}
    for scheme in SCHEMES:
        key = mldsa.generate_seed_only_key(openssl, work, scheme, f"client-{scheme}")
        leaf = mldsa.issue_leaf(
            openssl, work, client_ca, key, f"client-{scheme}", "client", san="client.armor.test",
        )
        mldsa.verify_positive_profile(openssl, client_ca, leaf, "client")
        client_identities[scheme] = {"key": key, "leaf": leaf}

    wrong_client_ca = mldsa.create_ca(
        openssl, work, "wrong-client-ed25519-root", "/CN=Untrusted Onyx Armor ML-DSA Client CA",
    )
    server_ca = pq.authority(openssl, work, "ML-DSA-65")
    server_identity = pq.leaf(openssl, work, "ML-DSA-65", server_ca)
    wrong_server_identity = pq.leaf(openssl, work, "ML-DSA-44", server_ca)
    mldsa.command(openssl, "verify", "-CAfile", server_ca[0], "-purpose", "sslserver", server_identity[0])
    mldsa.command(openssl, "verify", "-CAfile", server_ca[0], "-purpose", "sslserver", wrong_server_identity[0])
    server_root_der = work / "server-root.der"
    mldsa.command(openssl, "x509", "-in", server_ca[0], "-outform", "DER", "-out", server_root_der)
    return client_ca, client_identities, wrong_client_ca, server_identity, wrong_server_identity, server_root_der


def parse_openssl_version_token(output: str) -> str:
    lines = output.strip().splitlines()
    check(bool(lines), "OpenSSL version output was empty")
    version_line = lines[0].strip()
    match = re.match(r"^OpenSSL ([0-9]+\.[0-9]+\.[0-9]+)(?=\s|$)", version_line)
    check(match is not None, "OpenSSL version output lacked an exact version token", version_line)
    assert match is not None
    executable_version = match.group(1)
    library_markers = list(re.finditer(r"\bLibrary:", version_line))
    check(len(library_markers) <= 1, "OpenSSL version output had multiple Library markers", version_line)
    if library_markers:
        library_text = version_line[library_markers[0].end():]
        library_match = re.match(
            r"\s*OpenSSL ([0-9]+\.[0-9]+\.[0-9]+)(?=\s|\)|$)", library_text,
        )
        check(library_match is not None,
              "OpenSSL Library field lacked an exact version token", version_line)
        assert library_match is not None
        library_version = library_match.group(1)
        check(library_version == executable_version,
              "OpenSSL executable and Library versions differed",
              f"executable={executable_version}, library={library_version}")
    return executable_version


def expected_ticket_count_for_openssl_version(version_token: str) -> int:
    if version_token == "3.5.9":
        return 1
    if version_token == "4.1.1":
        return 0
    raise RuntimeError(f"unsupported OpenSSL version token: {version_token}")


def check_openssl_version_parser_controls() -> None:
    supported = (
        ("OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)", "3.5.9", 1),
        ("OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)", "4.1.1", 0),
    )
    for output, expected_version, expected_tickets in supported:
        version_token = parse_openssl_version_token(output)
        check(version_token == expected_version and
              expected_ticket_count_for_openssl_version(version_token) == expected_tickets,
              "OpenSSL version parser misclassified a supported exact version", output)
    rejected_outputs = (
        "OpenSSL 4.1.10 1 Dec 2026",
        "OpenSSL 3.5.90 29 Sep 2026",
        "OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.10 1 Dec 2026)",
    )
    for output in rejected_outputs:
        try:
            version_token = parse_openssl_version_token(output)
            expected_ticket_count_for_openssl_version(version_token)
        except RuntimeError:
            continue
        raise RuntimeError("OpenSSL version parser accepted an unsupported or mismatched version control")


def version_checks(openssl: str, go_bin: Path, go_cache: Path) -> tuple[str, str, str, int]:
    version_output = mldsa.command(openssl, "version").decode("ascii", "replace").strip()
    version_token = parse_openssl_version_token(version_output)
    expected_ticket_count = expected_ticket_count_for_openssl_version(version_token)
    groups = mldsa.command(openssl, "list", "-all-tls-groups").decode("ascii", "replace")
    check(GROUP in groups, "OpenSSL lacks X25519MLKEM768")
    algorithms = mldsa.command(openssl, "list", "-public-key-algorithms").decode("ascii", "replace")
    check(all(mldsa.SCHEMES[scheme][0] in algorithms for scheme in SCHEMES),
          "OpenSSL lacks one or more ML-DSA variants")
    env = go_peer.go_env(go_cache)
    env["GOCACHE"] = str(go_cache / "gocache")
    (go_cache / "gocache").mkdir(mode=0o700, parents=True, exist_ok=True)
    go_version = subprocess.run(
        (str(go_bin), "version"), env=env, cwd=ROOT, capture_output=True,
        timeout=10, text=True, check=False,
    )
    match = re.search(r"\bgo version go(\d+)\.(\d+)(?:\.(\d+))?\b", go_version.stdout)
    check(go_version.returncode == 0 and match is not None and
          (int(match.group(1)), int(match.group(2))) >= (1, 27),
          "Go 1.27 or newer is required", go_version.stdout + go_version.stderr)
    return version_token, version_output.splitlines()[0], go_version.stdout.strip(), expected_ticket_count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True, type=Path, help="next-major armor_mldsa_client executable")
    parser.add_argument("--go", required=True, type=Path, help="Go 1.27 or newer executable")
    parser.add_argument("--openssl", default="openssl", help="native OpenSSL 3.5.9 or 4.1.1 executable")
    args = parser.parse_args()
    client, go_bin = args.client.resolve(), args.go.resolve()
    check(client.is_file() and os.access(client, os.X_OK), "Armor ML-DSA client executable is unavailable")
    check(go_bin.is_file() and os.access(go_bin, os.X_OK), "Go executable is unavailable")
    openssl = str(Path(args.openssl).resolve()) if "/" in args.openssl else args.openssl

    old_umask = os.umask(0o077)
    try:
        cache = ROOT / ".zig-cache"
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        go_cache = cache / "rmap-bogo"
        go_cache.mkdir(mode=0o700, exist_ok=True)
        version_token, openssl_version, go_version, expected_ticket_count = version_checks(
            openssl, go_bin, go_cache,
        )
        check_openssl_version_parser_controls()
        check_new_session_ticket_parser_controls()
        print("PASS OpenSSL version parser exact-token and Library consistency controls")
        print("PASS NewSessionTicket parser accepted valid control and rejected malformed/empty controls")
        print(openssl_version)
        print(go_version)
        print(f"OpenSSL version contract: exact token={version_token}, expected NewSessionTicket count per "
              f"successful case={expected_ticket_count}")
        with tempfile.TemporaryDirectory(prefix="armor-mldsa-client-interop-", dir=cache) as temp:
            work = Path(temp)
            work.chmod(0o700)
            (client_ca, identities, wrong_client_ca, server_identity,
             wrong_server_identity, server_root_der) = make_credentials(
                openssl, work,
            )
            server_root_der_path = server_root_der
            client_ca_cert = client_ca["cert"]
            client_ca_der = client_ca["der"]
            build_dir = work / "go-build"
            build_dir.mkdir(mode=0o700)
            go_peer_binary = build_dir / "armor_go_mldsa_mtls"
            env = go_peer.go_env(go_cache)
            env["GOCACHE"] = str(go_cache / "gocache")
            build = subprocess.run(
                (str(go_bin), "build", "-trimpath", "-buildvcs=false", "-o", str(go_peer_binary), str(GO_SOURCE)),
                cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=180, text=True, check=False,
            )
            check(build.returncode == 0 and go_peer_binary.is_file(),
                  "standalone Go mTLS peer build failed", build.stdout)

            openssl_passes = 0
            ticket_trace_passes = 0
            observed_ticket_total = 0
            for scheme in SCHEMES:
                for suite in SUITES:
                    for hrr in (False, True):
                        ticket_count, ticket_lifetime, ticket_length = run_openssl_case(
                            client, openssl, work, suite, scheme, hrr, server_identity,
                            server_root_der_path, client_ca_der, client_ca_cert, identities[scheme],
                            expected_ticket_count,
                        )
                        ticket_detail = f"NewSessionTicket count expected={expected_ticket_count}, observed={ticket_count}"
                        if ticket_count == 1:
                            assert ticket_lifetime is not None and ticket_length is not None
                            ticket_detail += (f" (lifetime={ticket_lifetime}s, ticket-bytes={ticket_length})")
                        else:
                            ticket_detail += " (ClientHello PSK extensions 41 and 45 absent)"
                        print(f"PASS OpenSSL verified Armor {scheme} client, {suite}, "
                              f"{'HRR' if hrr else 'direct'}, exact cert and CertificateVerify, "
                              f"{ticket_detail}, client request and verified reversal echo")
                        openssl_passes += 1
                        ticket_trace_passes += 1
                        observed_ticket_total += ticket_count

            openssl_no_request_case(
                client, openssl, work, server_identity, server_root_der_path,
                client_ca_der, identities["mldsa65"],
            )
            print("PASS OpenSSL no-request refusal: no client certificate or proof flight")
            openssl_wrong_client_ca_case(
                client, openssl, work, server_identity, server_root_der_path,
                client_ca_der, wrong_client_ca["cert"], identities["mldsa65"],
            )
            print("PASS OpenSSL wrong-client-CA refusal: no client leaf or proof flight")
            openssl_incompatible_issuer_case(
                client, openssl, work, server_identity, server_root_der_path,
                client_ca_der, client_ca_cert, identities["mldsa65"],
            )
            print("PASS OpenSSL proof-only CertificateRequest refused the Ed25519-issued client identity")
            openssl_wrong_server_proof_case(
                client, openssl, work, wrong_server_identity, server_root_der_path,
                client_ca_der, client_ca_cert, identities["mldsa65"],
            )
            print("PASS OpenSSL trusted ML-DSA-44 server proof was refused before client identity flight")

            go_passes = 0
            for scheme in SCHEMES:
                for hrr in (False, True):
                    run_go_case(
                        client, go_peer_binary, work, scheme, hrr,
                        client_ca, identities[scheme],
                    )
                    print(f"PASS Go mTLS server verified Armor {scheme} client and reversal echo, "
                          f"{'HRR' if hrr else 'direct'}")
                    go_passes += 1

        check(openssl_passes == 18 and ticket_trace_passes == 18 and
              observed_ticket_total == 18 * expected_ticket_count and go_passes == 6,
              "ML-DSA client interop pass-count mismatch")
        print(
            "PASS Armor ML-DSA client acceptance: 18 OpenSSL mTLS matrix echoes "
            f"(3 schemes x 3 TLS 1.3 suites x direct/HRR; expected {expected_ticket_count} tickets per case, "
            f"observed {observed_ticket_total} total), with version-specific ticket evidence and verified reversal echo, "
            "four typed refusal cases "
            "(no request, wrong client CA, proof-only issuer, wrong server proof), "
            "and 6 Go mTLS echoes (3 schemes x direct/HRR)"
        )
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        sys.exit(f"FAIL Armor ML-DSA client interop: {exc}")
