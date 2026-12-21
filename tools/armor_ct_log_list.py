#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed CT v2 log-list fixtures and Armor s_client loopback interop.

The fixture helpers are intentionally importable by nearby interop drivers.
This script also exercises the public Armor s_client flags against a real
OpenSSL s_server, including authenticated withdrawal and pre-connect refusal
cases.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_ct_v2_interop as ct  # noqa: E402
import armor_ct_v2_tls as ct_tls  # noqa: E402
import armor_quic_status_interop as vec  # noqa: E402
import armor_tls_status_interop as tls  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / ".zig-cache" / "rmap-quic-proof"
POLICY_KEYS = ("aud", "version", "not_before", "expires", "min_distinct_logs", "logs")
LOG_KEYS = ("id", "spki", "scheme", "valid_from_ms", "valid_until_ms")
AUTHORITY_ALGORITHMS = {
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
}
LOG_SCHEMES = {"ed25519", "ecdsa_secp256r1_sha256"}
CLIENT_WAIT = 20


@dataclass(frozen=True)
class SignedListFixture:
    """Paths and digest needed to consume one compact signed policy fixture."""

    list_path: Path
    authority_path: Path
    checkpoint: str
    payload_bytes: bytes
    payload: dict[str, object]
    signing_key_path: Path | None = None

    @property
    def payload_sha256(self) -> str:
        return self.checkpoint.partition(":")[2]


def b64url_encode(data: bytes) -> str:
    """RFC 7515 base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode only canonical, unpadded base64url text."""
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("invalid base64url segment")
    raw = base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))
    if b64url_encode(raw) != text:
        raise ValueError("non-canonical base64url segment")
    return raw


def canonical_json(value: object) -> bytes:
    """Return deterministic compact ASCII JSON suitable for the JWS payload."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def validate_policy_payload(payload: dict[str, object]) -> None:
    if tuple(sorted(payload)) != tuple(sorted(POLICY_KEYS)):
        raise ValueError("policy payload has the wrong keys")
    if payload.get("aud") != "localhost":
        raise ValueError("test policy audience must be localhost")
    version = payload.get("version")
    not_before = payload.get("not_before")
    expires = payload.get("expires")
    quorum = payload.get("min_distinct_logs")
    logs = payload.get("logs")
    if any(type(n) is not int or n < 0 for n in (version, not_before, expires, quorum)):
        raise ValueError("policy version, times, and quorum must be unsigned integers")
    if version == 0 or expires <= not_before:
        raise ValueError("policy version or validity window is invalid")
    if not isinstance(logs, list) or (quorum == 0) != (len(logs) == 0):
        raise ValueError("only an empty policy may use zero quorum")
    if logs and not 1 <= quorum <= len(logs):
        raise ValueError("policy quorum is outside the log count")
    seen: set[str] = set()
    for item in logs:
        if not isinstance(item, dict) or tuple(sorted(item)) != tuple(sorted(LOG_KEYS)):
            raise ValueError("log entry has the wrong keys")
        ident, spki, scheme = item.get("id"), item.get("spki"), item.get("scheme")
        start, end = item.get("valid_from_ms"), item.get("valid_until_ms")
        if not isinstance(ident, str) or not isinstance(spki, str) or scheme not in LOG_SCHEMES:
            raise ValueError("log identifier, SPKI, or scheme is invalid")
        if type(start) is not int or type(end) is not int or start < 0 or end <= start:
            raise ValueError("log validity window is invalid")
        b64url_decode(ident)
        b64url_decode(spki)
        if ident in seen:
            raise ValueError("duplicate log identifier")
        seen.add(ident)


def policy_payload(
    version: int,
    logs: list[dict[str, object]],
    min_distinct_logs: int,
    not_before: int,
    expires: int,
    *,
    aud: str = "localhost",
) -> dict[str, object]:
    """Build and validate the exact six-key signed policy payload."""
    payload: dict[str, object] = {
        "aud": aud,
        "version": version,
        "not_before": not_before,
        "expires": expires,
        "min_distinct_logs": min_distinct_logs,
        "logs": logs,
    }
    # Wrong-audience fixtures are useful negative vectors and still have the
    # exact schema, so validate their shape separately from the required test
    # audience value.
    check = dict(payload)
    check["aud"] = "localhost"
    validate_policy_payload(check)
    if not isinstance(aud, str) or not aud:
        raise ValueError("audience must be a non-empty string")
    return payload


def log_entry(
    log_id: bytes,
    scheme: str,
    spki_der: bytes,
    valid_from_ms: int,
    valid_until_ms: int,
) -> dict[str, object]:
    """Encode one CT v2 log; log_id is the DER OID content octets."""
    if scheme not in LOG_SCHEMES:
        raise ValueError("unsupported CT v2 log scheme")
    if not log_id or len(log_id) > 127:
        raise ValueError("log identifier length is invalid")
    if not spki_der:
        raise ValueError("empty log SPKI")
    return {
        "id": b64url_encode(log_id),
        "spki": b64url_encode(spki_der),
        "scheme": scheme,
        "valid_from_ms": valid_from_ms,
        "valid_until_ms": valid_until_ms,
    }


def create_authority(
    openssl: str,
    env: dict[str, str],
    work: Path,
    algorithm: str,
    *,
    stem: str | None = None,
) -> tuple[Path, Path]:
    """Generate an ML-DSA authority key and canonical DER SubjectPublicKeyInfo."""
    if algorithm not in AUTHORITY_ALGORITHMS:
        raise ValueError("unsupported ML-DSA authority algorithm")
    stem = stem or algorithm.lower().replace("-", "")
    private_key = work / f"{stem}.key"
    authority = work / f"{stem}.authority.spki.der"
    canonical = work / f"{stem}.authority.canonical.der"
    vec.run((openssl, "genpkey", "-algorithm", algorithm, "-out", private_key), cwd=work, env=env)
    vec.run((openssl, "pkey", "-in", private_key, "-pubout", "-outform", "DER", "-out", authority),
            cwd=work, env=env)
    vec.run((openssl, "pkey", "-pubin", "-inform", "DER", "-in", authority,
             "-pubout", "-outform", "DER", "-out", canonical), cwd=work, env=env)
    vec.require(authority.read_bytes() == canonical.read_bytes(), "authority SPKI is not canonical DER")
    canonical.unlink()
    return private_key, authority


def sign_compact_jws(
    openssl: str,
    env: dict[str, str],
    work: Path,
    private_key: Path,
    payload: bytes | dict[str, object],
    algorithm: str,
    *,
    stem: str = "ct-log-list",
) -> bytes:
    """Sign ASCII protected.payload bytes with OpenSSL pkeyutl -sign -rawin."""
    if algorithm not in AUTHORITY_ALGORITHMS:
        raise ValueError("unsupported ML-DSA JWS algorithm")
    payload_bytes = payload if isinstance(payload, bytes) else canonical_json(payload)
    if not payload_bytes or any(byte > 0x7F for byte in payload_bytes):
        raise ValueError("JWS payload must be non-empty ASCII")
    header = canonical_json({"alg": algorithm, "typ": "armor-ct-v2+jws"})
    protected = b64url_encode(header)
    encoded_payload = b64url_encode(payload_bytes)
    signing_input = f"{protected}.{encoded_payload}".encode("ascii")
    message_path = work / f"{stem}.signing-input"
    signature_path = work / f"{stem}.signature"
    message_path.write_bytes(signing_input)
    vec.run((openssl, "pkeyutl", "-sign", "-rawin", "-inkey", private_key,
             "-in", message_path, "-out", signature_path), cwd=work, env=env)
    signature = signature_path.read_bytes()
    vec.require(bool(signature), "OpenSSL returned an empty ML-DSA signature")
    return f"{protected}.{encoded_payload}.{b64url_encode(signature)}".encode("ascii")


def write_signed_policy(
    openssl: str,
    env: dict[str, str],
    work: Path,
    private_key: Path,
    authority_spki: Path | bytes,
    algorithm: str,
    payload: dict[str, object],
    *,
    stem: str = "ct-log-list",
) -> SignedListFixture:
    """Write a compact JWS and authority file, returning a decoded-payload floor."""
    if algorithm not in AUTHORITY_ALGORITHMS:
        raise ValueError("unsupported ML-DSA JWS algorithm")
    if set(payload) != set(POLICY_KEYS):
        raise ValueError("policy payload has the wrong keys")
    payload_bytes = canonical_json(payload)
    compact = sign_compact_jws(openssl, env, work, private_key, payload_bytes, algorithm, stem=stem)
    list_path = work / f"{stem}.compact.jws"
    authority_path = work / f"{stem}.authority.spki.der"
    list_path.write_bytes(compact)
    authority_bytes = authority_spki.read_bytes() if isinstance(authority_spki, Path) else authority_spki
    authority_path.write_bytes(authority_bytes)
    digest = hashlib.sha256(payload_bytes).hexdigest()
    version = payload.get("version")
    if type(version) is not int:
        raise ValueError("policy version must be an integer")
    return SignedListFixture(list_path, authority_path, f"{version}:{digest}", payload_bytes, payload, private_key)


def verify_compact_jws(
    openssl: str,
    env: dict[str, str],
    work: Path,
    compact: bytes,
    authority_spki: Path,
) -> None:
    """OpenSSL positive control for the exact compact JWS signing input."""
    try:
        pieces = compact.decode("ascii").split(".")
        if len(pieces) != 3:
            raise ValueError
        header = json.loads(b64url_decode(pieces[0]))
        if header not in ({"alg": name, "typ": "armor-ct-v2+jws"} for name in AUTHORITY_ALGORITHMS):
            raise ValueError
        b64url_decode(pieces[1])
        signature = b64url_decode(pieces[2])
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        raise ValueError("compact JWS is malformed") from None
    message_path = work / "ct-list.verify-input"
    signature_path = work / "ct-list.verify-signature"
    message_path.write_bytes(f"{pieces[0]}.{pieces[1]}".encode("ascii"))
    signature_path.write_bytes(signature)
    vec.run((openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", authority_spki,
             "-in", message_path, "-sigfile", signature_path), cwd=work, env=env)


def _build_armor(zig: str, optimize: str, work: Path, env: dict[str, str]) -> Path:
    binary = work / "armor"
    vec.run((zig, "build-exe", f"-O{optimize}", "--dep", "onyx_server",
             "-Mroot=src/cli/armor_main.zig", f"-O{optimize}", "-Monyx_server=src/root.zig",
             "--cache-dir", work / "zig-cache", f"-femit-bin={binary}"),
            cwd=ROOT, env=env, timeout=900)
    vec.require(binary.is_file(), "zig did not emit the Armor CLI")
    return binary


def _run_client(command: list[str], cwd: Path, env: dict[str, str]) -> tuple[int, bytes]:
    try:
        result = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=CLIENT_WAIT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise vec.HarnessFailure(f"Armor s_client did not finish within its bound ({type(exc).__name__})") from None
    vec.require(len(result.stdout) <= vec.MAX_PROCESS_OUTPUT, "Armor s_client produced oversized output")
    return result.returncode, result.stdout


def _client_command(armor: Path, port: int, ca_file: Path, fixture: SignedListFixture,
                    *, min_logs: int | None = None) -> list[str]:
    command = [str(armor), "s_client", "-connect", f"127.0.0.1:{port}",
               "-CAfile", str(ca_file), "-servername", "localhost", "-groups", "X25519MLKEM768",
               "-require-mldsa", "-brief", "-ct-list", str(fixture.list_path),
               "-ct-authority", str(fixture.authority_path), "-ct-checkpoint", fixture.checkpoint]
    if min_logs is not None:
        command += ["-ct-min-logs", str(min_logs)]
    return command


def _verify_tls_trace(trace: bytes, leaf: bytes, staple: bytes, accepted: bool,
                      ct_info: bytes | None) -> None:
    """Check the real Armor ClientHello and server CertificateEntry evidence."""
    inbound, outbound, alerts = [], [], []
    for direction, version, content_type, length, data in tls.parse_trace(trace):
        vec.require(len(data) == length, "trace: message length mismatch")
        if content_type == "Handshake":
            vec.require(length >= 4 and tls.u(data, 1, 3) == length - 4, "trace: bad handshake header")
            if data[0] not in (1, 2):
                vec.require(version == "TLS 1.3", "trace: handshake version label")
            (inbound if direction == "<<<" else outbound).append((data[0], bytes(data[4:])))
        elif content_type == "Alert":
            vec.require(length == 2, "trace: bad alert")
            alerts.append((direction, data[0]))
    server_types = [kind for kind, _ in outbound if kind != 4]
    client_types = [kind for kind, _ in inbound if kind != 4]
    vec.require(server_types == [2, 8, 11, 15, 20], "trace: server did not send a full TLS 1.3 flight")
    vec.require(client_types == ([1, 20] if accepted else [1]), "trace: client handshake outcome differs")
    if accepted:
        vec.require(all(level != 2 for _, level in alerts), "trace: fatal alert on accepted handshake")
    else:
        fatal = [level for direction, level in alerts if direction == "<<<"]
        vec.require(not fatal or fatal[0] == 2, "trace: refusal alert is not fatal")

    out = {kind: body for kind, body in outbound}
    client_version, client_ciphers, client_exts = tls.parse_hello(inbound[0][1], False)
    server_version, server_ciphers, server_exts = tls.parse_hello(out[2], True)
    vec.require(client_version == b"\x03\x03", "trace: wrong ClientHello legacy version")
    vec.require(tls.need_ext(client_exts, 0) == b"\x00\x0c\x00\x00\x09localhost", "trace: wrong SNI")
    vec.require(client_exts.get(52) == b"", "trace: CT v2 offer missing")
    vec.require(tls.need_ext(client_exts, 5) == b"\x01\x00\x00\x00\x00", "trace: status_request missing")
    vec.require(41 not in client_exts and 41 not in server_exts, "trace: PSK unexpectedly offered")
    vec.require(client_ciphers.count(b"\x13\x01") == 1 and server_ciphers == [b"\x13\x01"],
                "trace: wrong TLS 1.3 cipher")
    groups = tls.id_list(tls.need_ext(client_exts, 10))
    shares = tls.key_share_groups(tls.need_ext(client_exts, 51))
    vec.require(0x11EC in groups and 0x11EC in shares, "trace: hybrid group missing")
    vec.require(server_version == b"\x03\x03" and tls.need_ext(server_exts, 43) == b"\x03\x04",
                "trace: wrong ServerHello version")
    selected = tls.need_ext(server_exts, 51)
    vec.require(tls.u(selected, 0, 2) == 0x11EC, "trace: wrong selected key exchange group")

    body = out[11]
    vec.require(body[:1] == b"\x00", "trace: wrong certificate context")
    certificate_list, end = tls.take(body, 1, 3)
    vec.require(end == len(body), "trace: malformed certificate list")
    cert, offset = tls.take(certificate_list, 0, 3)
    extensions, offset = tls.take(certificate_list, offset, 2)
    vec.require(offset == len(certificate_list) and cert == leaf, "trace: delivered leaf mismatch")
    expected = {5: b"\x01" + len(staple).to_bytes(3, "big") + staple}
    if ct_info is not None:
        expected[52] = ct_info
    found: dict[int, bytes] = {}
    offset = 0
    while offset < len(extensions):
        kind = tls.u(extensions, offset, 2)
        value, offset = tls.take(extensions, offset + 2, 2)
        vec.require(kind not in found, "trace: repeated certificate extension")
        found[kind] = value
    vec.require(found == expected, "trace: delivered status or CT extension differs from fixture")
    vec.require(out[15][:2] == b"\x09\x05", "trace: expected ML-DSA-65 CertificateVerify")


def _run_tls_case(ctx, private: Path, case: Path, armor: Path, label: str,
                  fixture: SignedListFixture, sct_list: bytes | None, accepted: bool,
                  *, min_logs: int | None = None, expect_error: str | None = None) -> None:
    if sct_list is None:
        (private / "serverinfo.pem").unlink(missing_ok=True)
    else:
        ct_tls.serverinfo(private, sct_list)
    port = tls.free_port()
    trace = private / f"{label}.trace"
    log = private / f"{label}.s_server.out"
    command = [ctx.openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-naccept", "1",
               "-no_ticket", "-tls1_3", "-groups", "X25519MLKEM768", "-num_tickets", "0",
               "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-www", "-cert", str(private / "leaf.pem"),
               "-key", str(private / "leaf.key"), "-status_file", str(case / "good.der"),
               "-msg", "-msgfile", str(trace)]
    if sct_list is not None:
        command += ["-serverinfo", str(private / "serverinfo.pem")]
    with open(log, "wb") as logf:
        server = subprocess.Popen(command, cwd=private, env=ctx.env, stdin=subprocess.DEVNULL,
                                  stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        deadline = time.monotonic() + tls.READY_WAIT
        while b"ACCEPT" not in log.read_bytes():
            vec.require(server.poll() is None, f"{label}: OpenSSL s_server exited before ready")
            vec.require(time.monotonic() < deadline, f"{label}: OpenSSL s_server did not become ready")
            time.sleep(0.02)
        code, output = _run_client(ctx.runner + _client_command(armor, port, case / "ca.pem", fixture,
                                                   min_logs=min_logs), private, ctx.env)
        if accepted:
            vec.require(code == 0, f"{label}: Armor s_client refused an accepted policy")
        else:
            vec.require(code == 1, f"{label}: missing Armor s_client refusal")
            if expect_error:
                vec.require(expect_error.encode("ascii") in output,
                            f"{label}: Armor s_client did not report {expect_error}")
        try:
            server_code = server.wait(timeout=tls.SERVER_EXIT_WAIT)
            vec.require(server_code == 0 or (not accepted and server_code == 1),
                        f"{label}: OpenSSL s_server exited unexpectedly")
        except subprocess.TimeoutExpired:
            raise vec.HarnessFailure(f"{label}: OpenSSL s_server did not close after client") from None
    finally:
        tls.kill(server)
    vec.require(trace.is_file() and trace.stat().st_size <= tls.MAX_TRACE,
                f"{label}: TLS trace missing or oversized")
    _verify_tls_trace(trace.read_bytes(), (case / "leaf.der").read_bytes(),
                      (case / "good.der").read_bytes(), accepted, sct_list)


def _run_no_dial_case(ctx, armor: Path, ca_file: Path, label: str,
                      fixture: SignedListFixture, *, min_logs: int | None = None,
                      expect_error: str | None = None,
                      rewrite_list: bytes | None = None) -> None:
    if rewrite_list is not None:
        fixture.list_path.write_bytes(rewrite_list)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.25)
        port = int(listener.getsockname()[1])
        code, output = _run_client(ctx.runner + _client_command(armor, port, ca_file, fixture, min_logs=min_logs),
                                   ca_file.parent, ctx.env)
        vec.require(code == 1, f"{label}: missing Armor s_client policy refusal")
        if expect_error:
            vec.require(expect_error.encode("ascii") in output,
                        f"{label}: Armor s_client did not report {expect_error}")
        try:
            accepted, _ = listener.accept()
            accepted.close()
        except TimeoutError:
            return
        raise vec.HarnessFailure(f"{label}: Armor s_client connected before policy rejection")


def _create_fixture(openssl: str, env: dict[str, str], work: Path, private: Path,
                    algorithm: str, logs: list[dict[str, object]], quorum: int,
                    now: int, *, version: int = 1, aud: str = "localhost",
                    expires: int | None = None, stem: str = "ct-log-list") -> SignedListFixture:
    signer, authority = create_authority(openssl, env, work, algorithm, stem=f"{stem}-{algorithm.lower()}")
    payload = policy_payload(version, logs, quorum, now - 60,
                             expires if expires is not None else now + 3600, aud=aud)
    return write_signed_policy(openssl, env, private, signer, authority, algorithm, payload, stem=stem)


def _make_tls_log(openssl: str, env: dict[str, str], work: Path, name: str,
                  scheme: str, now: int) -> tuple[Path, Path, dict[str, object]]:
    key, spki = ct.create_log(openssl, env, work, name, "ecdsa" if scheme == "ecdsa_secp256r1_sha256" else "ed25519")
    log_id = ct.LOG_IDS["ecdsa" if scheme == "ecdsa_secp256r1_sha256" else "ed25519"]
    entry = log_entry(log_id, scheme, spki.read_bytes(), 0, (now + 3600) * 1000)
    return key, spki, entry


def _run_matrix(ctx, private: Path, case: Path, now: int, armor: Path) -> None:
    # Keep the public CA PEM alongside the DER so Armor s_client can consume it.
    (case / "ca.pem").write_bytes((private / "ca.pem").read_bytes())
    leaf = (case / "leaf.der").read_bytes()
    issuer_spki = private / "issuer.spki.der"
    vec.run((ctx.openssl, "pkey", "-in", private / "ca.key", "-pubout", "-outform", "DER",
             "-out", issuer_spki), cwd=private, env=ctx.env)
    issuer_hash = hashlib.sha256(issuer_spki.read_bytes()).digest()
    tbs = ct.certificate_tbs(leaf)
    log_key, _, log = _make_tls_log(ctx.openssl, ctx.env, private, "policy-log", "ed25519", now)
    ed_item = ct.create_sct(ctx.openssl, ctx.env, private, stem="policy-positive-sct",
                      log_id=ct.LOG_IDS["ed25519"], scheme="ed25519", key_path=log_key,
                      tbs_der=tbs, issuer_hash=issuer_hash, entry="x509", timestamp_ms=now * 1000)
    one_sct = ct.trans_item_list([ed_item])
    two_key, _, two_log = _make_tls_log(ctx.openssl, ctx.env, private, "policy-log-two",
                                               "ecdsa_secp256r1_sha256", now)
    ec_item = ct.create_sct(ctx.openssl, ctx.env, private, stem="policy-second-sct",
                      log_id=ct.LOG_IDS["ecdsa"], scheme="ecdsa", key_path=two_key,
                      tbs_der=tbs, issuer_hash=issuer_hash, entry="x509", timestamp_ms=now * 1000)
    two_sct = ct.trans_item_list([ed_item, ec_item])
    logs = [log, two_log]

    # OpenSSL positive controls prove the fixture signer used the RFC compact
    # JWS input bytes and the generated DER authority is the matching key.
    positive_authorities: dict[str, tuple[Path, Path, SignedListFixture]] = {}
    for algorithm in AUTHORITY_ALGORITHMS:
        fixture = _create_fixture(ctx.openssl, ctx.env, private, private, algorithm, logs, 1, now,
                                  stem=f"policy-{algorithm.lower().replace('-', '')}")
        verify_compact_jws(ctx.openssl, ctx.env, private, fixture.list_path.read_bytes(), fixture.authority_path)
        positive_authorities[algorithm] = (fixture.authority_path, fixture.list_path, fixture)

    for algorithm, (_authority_path, _list_path, fixture) in positive_authorities.items():
        _run_tls_case(ctx, private, case, armor, f"positive-{algorithm.lower().replace('-', '')}",
                      fixture, one_sct, True)

    baseline = positive_authorities["ML-DSA-65"][2]
    _run_tls_case(ctx, private, case, armor, "no-sct", baseline, None, False,
                  expect_error="InsufficientScts")

    # An empty signed list at quorum zero is an authenticated withdrawal. It
    # is surfaced as a refusal before dialing; the old or built-in list cannot
    # silently take over.
    withdrawal = _create_fixture(ctx.openssl, ctx.env, private, private, "ML-DSA-65", [], 0, now,
                                 stem="policy-withdrawal")
    _run_no_dial_case(ctx, armor, case / "ca.pem", "withdrawal-no-fallback", withdrawal,
                      expect_error="PolicyWithdrawn")

    # A caller's minimum quorum is a floor on the signed value and is checked
    # before dialing, even if the served certificate has one matching SCT.
    _run_no_dial_case(ctx, armor, case / "ca.pem", "min-logs-floor", baseline,
                      min_logs=2, expect_error="InvalidPayload")

    # A signed two-log quorum then verifies the CLI flag and SCT enforcement
    # through an actual TLS handshake.
    strict_quorum = _create_fixture(ctx.openssl, ctx.env, private, private, "ML-DSA-65", logs, 2, now,
                                    stem="policy-strict-quorum")
    _run_tls_case(ctx, private, case, armor, "two-valid-logs", strict_quorum, two_sct, True, min_logs=2)
    _run_tls_case(ctx, private, case, armor, "min-logs-override", strict_quorum, one_sct, False,
                  min_logs=2, expect_error="InsufficientScts")

    expired = _create_fixture(ctx.openssl, ctx.env, private, private, "ML-DSA-65", logs, 1, now,
                              expires=now - 1, stem="policy-expired")
    _run_no_dial_case(ctx, armor, case / "ca.pem", "expiry", expired, expect_error="Expired")

    wrong_audience = _create_fixture(ctx.openssl, ctx.env, private, private, "ML-DSA-65", logs, 1, now,
                                     aud="wrong.example", stem="policy-wrong-audience")
    _run_no_dial_case(ctx, armor, case / "ca.pem", "wrong-audience", wrong_audience,
                      expect_error="AudienceMismatch")

    # The trusted checkpoint floor is part of the client configuration. A
    # lower version and same-version content change must both stop before dial.
    lower_floor = SignedListFixture(baseline.list_path, baseline.authority_path,
                                    f"2:{baseline.payload_sha256}", baseline.payload_bytes, baseline.payload,
                                    baseline.signing_key_path)
    _run_no_dial_case(ctx, armor, case / "ca.pem", "checkpoint-floor", lower_floor,
                      expect_error="VersionRollback")
    changed_payload = policy_payload(1, [log], 1, now - 60, now + 3700)
    changed_signer = baseline.signing_key_path
    vec.require(changed_signer is not None, "missing test authority private key")
    changed = write_signed_policy(ctx.openssl, ctx.env, private, changed_signer,
                                  positive_authorities["ML-DSA-65"][0], "ML-DSA-65", changed_payload,
                                  stem="policy-same-version-changed")
    same_floor = SignedListFixture(changed.list_path, changed.authority_path,
                                   f"1:{baseline.payload_sha256}", changed.payload_bytes, changed.payload,
                                   changed.signing_key_path)
    _run_no_dial_case(ctx, armor, case / "ca.pem", "same-version-changed-content", same_floor,
                      expect_error="CheckpointConflict")

    # A valid signature under a different ML-DSA key is not accepted by the
    # configured authority, even when every payload field is otherwise valid.
    wrong_signer, wrong_authority = create_authority(ctx.openssl, ctx.env, private, "ML-DSA-65",
                                                     stem="untrusted-authority")
    wrong_key_payload = policy_payload(1, logs, 1, now - 60, now + 3600)
    wrong_key = write_signed_policy(ctx.openssl, ctx.env, private, wrong_signer,
                                    baseline.authority_path, "ML-DSA-65", wrong_key_payload,
                                    stem="policy-wrong-key")
    # Use the configured authority file as-is; the compact signature came from
    # the independently generated wrong key.
    del wrong_authority
    _run_no_dial_case(ctx, armor, case / "ca.pem", "wrong-key", wrong_key,
                      expect_error="BadSignature")

    malformed = SignedListFixture(baseline.list_path, baseline.authority_path, baseline.checkpoint,
                                  baseline.payload_bytes, baseline.payload, baseline.signing_key_path)
    _run_no_dial_case(ctx, armor, case / "ca.pem", "invalid-list", malformed,
                      rewrite_list=baseline.list_path.read_bytes() + b"\n", expect_error="BadCtListInput")

    # Sign and verify all three supported protected alg values independent of
    # the full TLS matrix; this also checks strict header selection.
    vec.require(set(positive_authorities) == set(AUTHORITY_ALGORITHMS), "missing authority algorithm fixture")


def execute(args: argparse.Namespace, work: Path) -> list[str]:
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath),
           "HOME": os.environ.get("HOME", str(work)), "OPENSSL_CONF": os.devnull}
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    openssl = vec.resolve_executable(args.openssl, "openssl")
    zig = vec.resolve_executable(args.zig, "zig")
    version_line = vec.openssl_text(openssl, env, work, "version").strip()
    vec.require(vec.OPENSSL_VERSION.match(version_line) is not None,
                "CT log-list interop requires OpenSSL 3.5.x or 4.x")
    if args.qemu:
        vec.require(args.armor is not None, "--qemu requires an ARM64 --armor executable")
    armor = Path(args.armor).resolve() if args.armor else _build_armor(zig, args.optimize, work, env)
    vec.require(armor.is_file(), "Armor CLI executable does not exist")
    ctx = types.SimpleNamespace(openssl=openssl, env=env, armor=armor,
                                runner=[vec.resolve_executable(args.qemu, "qemu")] if args.qemu else [])
    _case, _ca_der, _leaf_der, _private = vec.mint_issuer(
        openssl, env, work, "ct-list-leaf", "ED25519", leaf_kind="ML-DSA-65",
        live_check=lambda private, case, now: _run_matrix(ctx, private, case, now, armor),
    )
    return [version_line.split(" (")[0][:60],
            "PASS signed CT v2 lists: 3 ML-DSA authorities, 4 accepted and 2 refused TLS handshakes, 8 pre-dial refusals"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--qemu", help="runner for an ARM64 --armor executable")
    parser.add_argument("--armor", help="use an existing built Armor CLI instead of building one")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe", "ReleaseFast"), default="Debug")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.umask(0o077)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="ct-list-", dir=SCRATCH) as tmp:
            work = Path(tmp)
            work.chmod(0o700)
            for line in execute(args, work):
                print(line, flush=True)
        return 0
    except (vec.HarnessFailure, OSError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, vec.HarnessFailure) else type(exc).__name__
        print(f"FAIL CT signed log list: {reason}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
