#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate disposable OpenSSL OCSP vectors and run the Armor QUIC tests.

OpenSSL creates four independent issuer keys (Ed25519 and ML-DSA-44/65/87),
four Must-Staple ML-DSA-65 leaves, and six signed status responses per issuer.
Only public DER, a test epoch, and the OCSP response bytes are embedded into
the disposable Zig test module. Private keys stay in a private temporary tree
under ``.zig-cache`` and are removed on every exit path.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
SCRATCH = ROOT / ".zig-cache" / "rmap-quic-proof"
OPENSSL_VERSION = re.compile(r"^OpenSSL (?:3\.5\.\d+|4\.\d+\.\d+)(?:\s|$)")
ISSUERS = (
    ("ED25519", "ED25519", 0x0807),
    ("ML-DSA-44", "ML-DSA-44", 0x0904),
    ("ML-DSA-65", "ML-DSA-65", 0x0905),
    ("ML-DSA-87", "ML-DSA-87", 0x0906),
)
RESPONSES = ("good", "by-key", "other-serial", "revoked", "unknown", "no-next")
MAX_PROCESS_OUTPUT = 64 * 1024


class HarnessFailure(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise HarnessFailure(message)


def resolve_executable(value: str, label: str) -> str:
    candidate = Path(value)
    if candidate.is_absolute() or os.sep in value:
        resolved = candidate.resolve()
    else:
        found = shutil.which(value)
        require(found is not None, f"could not find {label} on PATH")
        resolved = Path(found).resolve()
    require(resolved.is_file(), f"{label} does not exist: {resolved}")
    return str(resolved)


def run(argv: Sequence[str], *, cwd: Path, env: dict[str, str], timeout: int = 30) -> bytes:
    try:
        result = subprocess.run(
            list(argv), cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HarnessFailure(f"could not run {Path(argv[0]).name}: {type(exc).__name__}") from None
    output = result.stdout + result.stderr
    require(len(output) <= MAX_PROCESS_OUTPUT, f"{Path(argv[0]).name} produced oversized output")
    if result.returncode != 0:
        raise HarnessFailure(f"{Path(argv[0]).name} exited with status {result.returncode}")
    return output


def openssl_text(openssl: str, env: dict[str, str], cwd: Path, *args: object) -> str:
    output = run((openssl, *map(str, args)), cwd=cwd, env=env)
    return output.decode("ascii", "replace")


def vector(value: bytes, width: int) -> bytes:
    if len(value) >= 1 << (8 * width):
        raise HarnessFailure("generated public vector is too large for its TLS length field")
    return len(value).to_bytes(width, "big") + value


def extension_body(leaf_der: bytes, status_der: bytes) -> bytes:
    cert_entry = vector(leaf_der, 3) + vector(b"\x00\x05" + vector(b"\x01" + vector(status_der, 3), 2), 2)
    return b"\x00" + vector(cert_entry, 3)


def utc(epoch: float) -> str:
    import datetime as dt

    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%y%m%d%H%M%SZ")


def status_index(mode: str, expiry: str, revoked_at: str) -> str:
    if mode == "unknown":
        return ""
    if mode == "revoked":
        return f"R\t{expiry}\t{revoked_at}\t2A\tunknown\t/CN=localhost\n"
    if mode == "other-serial":
        return f"V\t{expiry}\t\t2B\tunknown\t/CN=localhost\n"
    return f"V\t{expiry}\t\t2A\tunknown\t/CN=localhost\n"


def mint_issuer(
    openssl: str,
    env: dict[str, str],
    work: Path,
    folder_name: str,
    algorithm: str,
    *,
    leaf_kind: str = "ML-DSA-65",
    live_check=None,
) -> tuple[Path, bytes, bytes, tuple[bytes, ...]]:
    if leaf_kind == "ML-DSA-65":
        leaf_key_args = ("-newkey", "ML-DSA-65")
    elif leaf_kind == "P-256":
        leaf_key_args = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256")
    else:
        raise HarnessFailure(f"unsupported leaf kind {leaf_kind!r}")
    case = work / folder_name
    case.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="private-", dir=work) as private_dir:
        private = Path(private_dir)
        private.chmod(0o700)

        openssl_text(
            openssl, env, private,
            "req", "-x509", "-newkey", algorithm, "-nodes",
            "-subj", "/CN=Armor OCSP fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,digitalSignature,cRLSign",
            "-days", "5", "-set_serial", "1",
            "-keyout", "ca.key", "-out", "ca.pem",
        )
        openssl_text(
            openssl, env, private,
            "req", "-new", *leaf_key_args, "-nodes",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
            "-addext", "tlsfeature=status_request",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
            "-keyout", "leaf.key", "-out", "leaf.csr",
        )
        openssl_text(
            openssl, env, private,
            "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "42", "-days", "3", "-copy_extensions", "copy", "-out", "leaf.pem",
        )
        # Use a second leaf with serial 0x2B under the same issuer.
        openssl_text(
            openssl, env, private,
            "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "43", "-days", "3", "-copy_extensions", "copy", "-out", "other.pem",
        )
        checked = openssl_text(
            openssl, env, private,
            "verify", "-purpose", "sslserver", "-verify_hostname", "localhost",
            "-trusted", "ca.pem", "leaf.pem",
        )
        require(checked.strip().endswith("leaf.pem: OK"), "OpenSSL did not accept the generated server chain")

        leaf_text = openssl_text(openssl, env, private, "x509", "-in", "leaf.pem", "-noout", "-text")
        ca_text = openssl_text(openssl, env, private, "x509", "-in", "ca.pem", "-noout", "-text")
        if leaf_kind == "P-256":
            require("id-ecPublicKey" in leaf_text and "prime256v1" in leaf_text,
                    "generated leaf is not P-256")
        else:
            require("Public Key Algorithm: ML-DSA-65" in leaf_text, "generated leaf is not ML-DSA-65")
        require("TLS Feature" in leaf_text and "status_request" in leaf_text,
                "generated leaf does not carry Must-Staple")
        require(f"Public Key Algorithm: {algorithm}" in ca_text,
                f"generated issuer is not {algorithm}")

        for name in ("leaf", "ca"):
            openssl_text(openssl, env, private, "x509", "-in", f"{name}.pem", "-outform", "DER", "-out", case / f"{name}.der")

        openssl_text(
            openssl, env, private,
            "ocsp", "-issuer", "ca.pem", "-cert", "leaf.pem", "-no_nonce",
            "-reqout", case / "request.der",
        )

        now = int(time.time())
        expiry = utc(now + 3 * 24 * 60 * 60)
        revoked_at = utc(now)
        for mode in RESPONSES:
            (private / "index").write_text(status_index(mode, expiry, revoked_at), encoding="ascii")
            serial = "2B" if mode == "other-serial" else "2A"
            args: list[object] = [
                "ocsp", "-index", "index", "-CA", "ca.pem", "-rsigner", "ca.pem", "-rkey", "ca.key",
                "-issuer", "ca.pem", "-serial", f"0x{serial}", "-resp_no_certs", "-no_nonce",
                "-respout", case / f"{mode}.der",
            ]
            if mode != "no-next":
                args.extend(("-nmin", "30"))
            if mode == "by-key":
                args.append("-resp_key_id")
            openssl_text(openssl, env, private, *args)

            cert_name = "other.pem" if mode == "other-serial" else "leaf.pem"
            check = openssl_text(
                openssl, env, private,
                "ocsp", "-issuer", "ca.pem", "-cert", cert_name,
                "-respin", case / f"{mode}.der", "-CAfile", "ca.pem", "-verify_other", "ca.pem", "-no_nonce",
            )
            expected_status = "revoked" if mode == "revoked" else "unknown" if mode == "unknown" else "good"
            require("Response verify OK" in check and f": {expected_status}" in check,
                    f"OpenSSL did not verify its {mode} response for {folder_name}")

        all_private = tuple((private / name).read_bytes() for name in ("ca.key", "leaf.key"))
        ca_der = (case / "ca.der").read_bytes()
        leaf_der = (case / "leaf.der").read_bytes()
        (case / "time").write_text(str(now), encoding="ascii")

        if live_check is not None:
            live_check(private, case, now)

    for mode in RESPONSES:
        (case / f"{mode}.body").write_bytes(extension_body(leaf_der, (case / f"{mode}.der").read_bytes()))

    # Recreate public PEM inputs from the DER after the temporary key directory
    # has been removed. The optional Armor CLI replay has no private-key files.
    for name in ("leaf", "ca"):
        openssl_text(
            openssl, env, case,
            "x509", "-inform", "DER", "-in", case / f"{name}.der",
            "-out", case / f"{name}.pem",
        )
    return case, ca_der, leaf_der, all_private


class LoopbackOcspServer(HTTPServer):
    allow_reuse_address = True

    def __init__(self, request_der: bytes, response_der: bytes) -> None:
        self.expected_request = request_der
        self.response_der = response_der
        self.request_count = 0
        self.failure: str | None = None
        super().__init__(("127.0.0.1", 0), LoopbackOcspHandler)
        self.timeout = 1.0


class LoopbackOcspHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _reject(self, reason: str) -> None:
        if self.server.failure is None:  # type: ignore[attr-defined]
            self.server.failure = reason  # type: ignore[attr-defined]
        body = b"request rejected"
        self.send_response(400)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self) -> None:
        server = self.server
        server.request_count += 1  # type: ignore[attr-defined]
        self.connection.settimeout(5.0)
        if server.request_count != 1:  # type: ignore[attr-defined]
            self._reject("more than one request")
            return
        if self.path != "/ocsp":
            self._reject("request path was not /ocsp")
            return
        if self.headers.get("Content-Type") != "application/ocsp-request":
            self._reject("wrong request content type")
            return
        try:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                raise ValueError
            length = int(raw_length, 10)
        except ValueError:
            self._reject("missing or malformed Content-Length")
            return
        if length < 0 or length > 64 * 1024:
            self._reject("request body exceeded the bound")
            return
        body = self.rfile.read(length)
        if len(body) != length or body != server.expected_request:  # type: ignore[attr-defined]
            self._reject("request body differed from OpenSSL request.der")
            return

        response = server.response_der  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "application/ocsp-response")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(response)
        self.close_connection = True

    def do_GET(self) -> None:
        self.server.request_count += 1  # type: ignore[attr-defined]
        self._reject("unexpected GET request")


def armor_run(
    armor: str,
    arguments: Sequence[str],
    private_materials: Sequence[bytes],
    label: str,
) -> tuple[subprocess.CompletedProcess[bytes], str]:
    env = dict(os.environ)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(key, None)
    try:
        result = subprocess.run(
            (armor, *arguments), cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HarnessFailure(f"Armor CLI {label} did not complete: {type(exc).__name__}") from None
    output = result.stdout + b"\n" + result.stderr
    require(len(output) <= MAX_PROCESS_OUTPUT, f"Armor CLI {label} produced oversized output")
    check_no_private_output(output, private_materials)
    return result, output.decode("utf-8", "replace")


def armor_fetch(
    armor: str,
    case: Path,
    status_name: str,
    status_der: bytes,
    epoch: int,
    output_path: Path,
    expected_error: str | None,
    private_materials: Sequence[bytes],
) -> None:
    require(not output_path.exists(), f"Armor output path already exists: {output_path.name}")
    request_der = (case / "request.der").read_bytes()
    server = LoopbackOcspServer(request_der, status_der)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/ocsp"
    command = (
        "ocsp", "-fetch", "-cert", str(case / "leaf.pem"), "-issuer", str(case / "ca.pem"),
        "-url", url, "-at", str(epoch), "-out", str(output_path),
    )
    try:
        result, output = armor_run(armor, command, private_materials, f"fetch {case.name}/{status_name}")
    finally:
        server.shutdown()
        thread.join(timeout=2.0)
        server.server_close()
    require(not thread.is_alive(), f"loopback OCSP responder did not stop for {case.name}/{status_name}")
    require(server.request_count == 1, f"Armor sent {server.request_count} requests for {case.name}/{status_name}")
    require(server.failure is None, f"loopback request check failed for {case.name}/{status_name}: {server.failure}")

    if expected_error is None:
        require(result.returncode == 0, f"Armor fetch refused expected-good {case.name}/{status_name}")
        require("Response verifies: OK" in output, f"Armor fetch omitted success marker for {case.name}/{status_name}")
        require(output_path.is_file(), f"Armor fetch did not save {case.name}/{status_name}")
        require(output_path.read_bytes() == status_der, f"Armor fetch saved different DER for {case.name}/{status_name}")
    else:
        require(result.returncode == 1, f"Armor fetch did not refuse {case.name}/{status_name}, expected {expected_error}")
        require(result.stderr.strip() == f"armor ocsp: {expected_error}".encode("ascii"), f"Armor fetch returned the wrong error for {case.name}/{status_name}")
        require(not output_path.exists(), f"Armor fetch saved a refused {case.name}/{status_name} response")


def armor_offline(
    armor: str,
    case: Path,
    status_name: str,
    epoch: int,
    expected_error: str | None,
    private_materials: Sequence[bytes],
    *,
    filter_serial: bool = True,
) -> None:
    status_path = case / f"{status_name}.der"
    command = ["ocsp", "-in", str(status_path), "-inform", "der", "-verify"]
    if filter_serial:
        command.extend(("-serial", "2a"))
    command.extend(("-noout", "-CAfile", str(case / "ca.pem"), "-at", str(epoch)))
    label = f"{case.name}/{status_name} at {epoch} (serial filter {filter_serial})"
    result, _ = armor_run(armor, command, private_materials, f"offline {label}")
    if expected_error is None:
        if not filter_serial:
            require(
                result.returncode == 0 and result.stdout.strip() == b"Response verifies: OK" and not result.stderr,
                f"Armor no-serial offline verification refused expected-good {label}",
            )
        else:
            require(result.returncode == 0 and result.stdout.strip() == b"serial 2a: staple servable" and not result.stderr, f"Armor offline verification refused expected-good {label}")
    else:
        require(result.returncode == 1 and not result.stdout, f"Armor offline verification did not refuse {label}, expected {expected_error}")
        require(result.stderr.strip() == f"armor ocsp: {expected_error}".encode("ascii"), f"Armor offline verification returned the wrong error for {label}")


def armor_update_field(openssl: str, case: Path, field: str) -> int:
    from datetime import datetime, timezone

    require(field in ("This Update", "Next Update"), f"unsupported OCSP update field {field}")
    env = {"PATH": os.environ.get("PATH", ""), "OPENSSL_CONF": os.devnull}
    text = openssl_text(openssl, env, case, "ocsp", "-respin", case / "good.der", "-noverify", "-text")
    matches = re.findall(rf"^[ \t]*{re.escape(field)}:[ \t]*(.+?)[ \t]*$", text, re.MULTILINE)
    require(len(matches) == 1, f"expected exactly one {field} for {case.name}/good, got {len(matches)}")
    parsed = re.fullmatch(r"([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4}) GMT", matches[0])
    require(parsed is not None, f"{field} for {case.name}/good is not a UTC GMT timestamp")
    months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    require(parsed.group(1) in months, f"{field} for {case.name}/good has an unknown month")
    try:
        moment = datetime(
            int(parsed.group(6)), months.index(parsed.group(1)) + 1, int(parsed.group(2)),
            int(parsed.group(3)), int(parsed.group(4)), int(parsed.group(5)), tzinfo=timezone.utc,
        )
    except ValueError:
        raise HarnessFailure(f"{field} for {case.name}/good is not a valid date") from None
    return int(moment.timestamp())


def armor_next_update(openssl: str, case: Path) -> int:
    return armor_update_field(openssl, case, "Next Update")


def run_armor_replay(armor: str, case_dirs: Sequence[Path], private_materials: Sequence[bytes], openssl: str) -> None:
    require(len(case_dirs) == 4, f"expected 4 Armor OCSP cases, got {len(case_dirs)}")
    expected_fetch_error = {
        "good": None,
        "by-key": None,
        "other-serial": "NoMatchingResponse",
        "revoked": "Revoked",
        "unknown": "UnknownStatus",
        "no-next": "Stale",
    }
    # Without -serial, every entry must be current and good under this issuer.
    # This does not bind the response to the particular leaf we fetched for.
    expected_offline_error = {**expected_fetch_error, "other-serial": "UnknownStatus"}
    expected_noserial_error = {**expected_offline_error, "other-serial": None}
    base_outcomes = base_positives = base_refusals = base_fetches = 0
    edge_outcomes = edge_positives = edge_refusals = edge_fetches = 0
    ns_outcomes = ns_positives = ns_refusals = 0

    for case in case_dirs:
        base_epoch = int((case / "time").read_text(encoding="ascii")) + 10
        scenarios = [(name, name, base_epoch) for name in RESPONSES]
        scenarios.extend((
            ("good-late", "good", base_epoch + 7200),
            ("by-key-early", "by-key", base_epoch - 7200),
        ))
        for name, status_name, epoch in scenarios:
            status_der = (case / f"{status_name}.der").read_bytes()
            fetch_error = "Stale" if name == "good-late" else expected_fetch_error[status_name]
            offline_error = "Stale" if name == "good-late" else expected_offline_error[status_name]
            if name == "by-key-early":
                fetch_error = "Stale"
                offline_error = "Stale"

            output_path = case / f"armor-{name}-fetch.der"
            armor_fetch(armor, case, name, status_der, epoch, output_path, fetch_error, private_materials)
            base_outcomes += 1
            base_fetches += 1
            if fetch_error is None:
                base_positives += 1
            else:
                base_refusals += 1

            armor_offline(armor, case, status_name, epoch, offline_error, private_materials)
            base_outcomes += 1
            if offline_error is None:
                base_positives += 1
            else:
                base_refusals += 1

    require(base_outcomes == 64, f"expected 64 baseline Armor outcomes, got {base_outcomes}")
    require(
        base_positives == 16 and base_refusals == 48 and base_fetches == 32,
        f"expected 16 positive/48 refused/32 fetch baseline outcomes, got {base_positives}/{base_refusals}/{base_fetches}",
    )

    for case in case_dirs:
        next_update = armor_next_update(openssl, case)
        good_der = (case / "good.der").read_bytes()
        fetch_bounds = (
            ("boundary-fetch-plus299", next_update + 299, None),
            ("boundary-fetch-plus300", next_update + 300, "Stale"),
        )
        for name, epoch, expected_error in fetch_bounds:
            armor_fetch(armor, case, name, good_der, epoch, case / f"armor-{name}.der", expected_error, private_materials)
            edge_outcomes += 1
            edge_fetches += 1
            if expected_error is None:
                edge_positives += 1
            else:
                edge_refusals += 1
        offline_bounds = (
            (next_update - 1, None),
            (next_update, "Stale"),
        )
        for epoch, expected_error in offline_bounds:
            armor_offline(armor, case, "good", epoch, expected_error, private_materials)
            edge_outcomes += 1
            if expected_error is None:
                edge_positives += 1
            else:
                edge_refusals += 1

    total_outcomes = base_outcomes + edge_outcomes
    total_positives = base_positives + edge_positives
    total_refusals = base_refusals + edge_refusals
    total_fetches = base_fetches + edge_fetches
    require(
        edge_outcomes == 16 and edge_positives == 8 and edge_refusals == 8 and edge_fetches == 8,
        f"expected 16/8/8/8 boundary outcomes/positives/refusals/fetches, got {edge_outcomes}/{edge_positives}/{edge_refusals}/{edge_fetches}",
    )
    require(total_outcomes == 80, f"expected 80 Armor outcomes, got {total_outcomes}")
    require(
        total_positives == 24 and total_refusals == 56 and total_fetches == 40,
        f"expected 24 positive/56 refused/40 fetch outcomes, got {total_positives}/{total_refusals}/{total_fetches}",
    )

    for case in case_dirs:
        base_epoch = int((case / "time").read_text(encoding="ascii")) + 10
        this_update = armor_update_field(openssl, case, "This Update")
        next_update = armor_update_field(openssl, case, "Next Update")
        ns_scenarios = [(name, base_epoch, expected_noserial_error[name]) for name in RESPONSES]
        ns_scenarios.extend((
            ("good", base_epoch + 7200, "Stale"),
            ("by-key", base_epoch - 7200, "Stale"),
            ("good", next_update - 1, None),
            ("good", next_update, "Stale"),
            ("good", this_update - 1, "Stale"),
            ("good", this_update, None),
        ))
        for status_name, epoch, expected_error in ns_scenarios:
            armor_offline(armor, case, status_name, epoch, expected_error, private_materials, filter_serial=False)
            ns_outcomes += 1
            if expected_error is None:
                ns_positives += 1
            else:
                ns_refusals += 1

    require(
        ns_outcomes == 48 and ns_positives == 20 and ns_refusals == 28,
        f"expected 48/20/28 no-serial outcomes/positives/refusals, got {ns_outcomes}/{ns_positives}/{ns_refusals}",
    )

    grand_outcomes = total_outcomes + ns_outcomes
    grand_positives = total_positives + ns_positives
    grand_refusals = total_refusals + ns_refusals
    offline_invocations = (base_outcomes - base_fetches) + (edge_outcomes - edge_fetches) + ns_outcomes
    require(grand_outcomes == 128, f"expected 128 Armor outcomes, got {grand_outcomes}")
    require(
        grand_positives == 44 and grand_refusals == 84 and total_fetches == 40,
        f"expected 44 positive/84 refused/40 fetch outcomes, got {grand_positives}/{grand_refusals}/{total_fetches}",
    )
    require(offline_invocations == 88, f"expected 88 offline invocations, got {offline_invocations}")
    print(f"PASS Armor CLI OCSP baseline: {base_outcomes} outcomes; {base_positives} positive, {base_refusals} expected refusals; {base_fetches} single-request loopback fetches")
    print(f"PASS Armor CLI OCSP expiration boundaries: {edge_outcomes} outcomes; {edge_positives} positive, {edge_refusals} expected refusals; {edge_fetches} fetches (fetch +299 ok/+300 Stale; offline -1 ok/0 Stale per issuer)")
    print(f"PASS Armor CLI OCSP no-serial offline: {ns_outcomes} outcomes; {ns_positives} positive, {ns_refusals} expected refusals (next -1 ok/0 Stale, this -1 Stale/0 ok per issuer)")
    print(f"PASS Armor CLI OCSP total: {grand_outcomes} outcomes; {grand_positives} positive, {grand_refusals} refusals; {total_fetches} fetches")


def private_forms(material: bytes) -> tuple[bytes, ...]:
    forms = [material, material.hex().encode("ascii"), base64.b64encode(material).rstrip(b"=")]
    lines = material.strip().splitlines()
    if len(lines) > 2 and lines[0].startswith(b"-----BEGIN ") and lines[-1].startswith(b"-----END "):
        payload = b"".join(lines[1:-1])
        decoded = base64.b64decode(payload)
        forms.extend((payload, decoded, decoded.hex().encode("ascii"), base64.b64encode(decoded).rstrip(b"=")))
    return tuple(forms)


def check_no_private_output(output: bytes, private_materials: Sequence[bytes]) -> None:
    require(b"PRIVATE KEY" not in output, "tool output exposed private-key material")
    normalized = b"".join(output.split())
    for private in private_materials:
        for form in private_forms(private):
            if form and (form in output or b"".join(form.split()) in normalized):
                raise HarnessFailure("tool output exposed private-key material")


def forward(result: subprocess.CompletedProcess[bytes], private_materials: Sequence[bytes]) -> None:
    output = result.stdout + b"\n" + result.stderr
    require(len(output) <= MAX_PROCESS_OUTPUT, "Zig produced oversized output")
    check_no_private_output(output, private_materials)
    if result.stdout:
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
        sys.stderr.buffer.flush()


def run_process(command: Sequence[str], private_materials: Sequence[bytes], label: str,
                timeout: int = 300) -> subprocess.CompletedProcess[bytes]:
    try:
        result = subprocess.run(
            list(command), cwd=ROOT, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HarnessFailure(f"{label} did not complete: {type(exc).__name__}") from None
    forward(result, private_materials)
    return result


def parse_test_count(output: bytes) -> int:
    match = re.search(rb"\bAll\s+(\d+)\s+tests?\s+passed\b", output, re.IGNORECASE)
    require(match is not None, "Zig did not report a completed test run")
    return int(match.group(1))


def write_hash_manifest(work: Path, case_dirs: Sequence[Path]) -> None:
    lines: list[str] = []
    for case in case_dirs:
        for path in sorted(case.iterdir()):
            if path.is_file() and path.name != "public.sha256":
                relative = path.relative_to(work)
                lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative.as_posix()}\n")
    manifest = work / "public.sha256"
    manifest.write_text("".join(lines), encoding="ascii")
    for line in manifest.read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        require(hashlib.sha256((work / name).read_bytes()).hexdigest() == digest,
                "public fixture checksum verification failed")


def public_digest(case: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(case.iterdir()):
        if not path.is_file() or path.name.endswith(".body"):
            continue
        digest.update(path.name.encode("ascii") + b"\x00")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def validate_emit_bin(value: str | None) -> Path | None:
    if value is None:
        return None
    dest = Path(value)
    if not dest.is_absolute():
        dest = ROOT / dest
    resolved = dest.resolve(strict=False)
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        raise HarnessFailure("Windows test binary destination must be under the repository") from None
    require(not resolved.exists(), "Windows test binary destination must not already exist")
    require(resolved.parent.is_dir(), "Windows test binary parent directory must already exist")
    return resolved


def compile_and_run(args: argparse.Namespace, work: Path, private_materials: Sequence[bytes]) -> int:
    vectors = work / "ocsp-vectors"
    source = ROOT / "tools" / "armor_quic_status.zig"
    require(source.is_file(), "Armor QUIC status Zig tests are missing")
    probe = vectors / "probe.zig"
    shutil.copyfile(source, probe)

    cache = work / "zig-cache"
    cache.mkdir(mode=0o700)
    global_cache = cache / "global"
    global_cache.mkdir(mode=0o700)
    binary = work / "armor-quic-status-test"
    command = [
        args.zig, "test", "--cache-dir", str(cache), "--global-cache-dir", str(global_cache),
        "--test-filter", "OpenSSL",
    ]
    module_target: list[str] = []
    if args.qemu:
        module_target = ["-target", "aarch64-linux-musl"]
        command.extend(("--test-no-exec", f"-femit-bin={binary}"))
    elif args.target is None:
        module_target = []
    command.extend((
        *module_target, f"-O{args.optimize}", "--dep", "onyx_server", f"-Mroot={probe}",
        *module_target, f"-O{args.optimize}", "-Monyx_server=src/root.zig",
    ))
    result = run_process(command, private_materials, "Zig OCSP vector compilation")
    require(result.returncode == 0, "Zig OCSP vector compilation failed")
    if not args.qemu:
        count = parse_test_count(result.stdout + b"\n" + result.stderr)
        require(count == 4, f"expected exactly 4 OpenSSL issuer tests, got {count}")
        print("PASS OpenSSL OCSP Zig tests: 4/4 issuer suites; 24 signed response vectors")
    else:
        qemu = resolve_executable(args.qemu, "qemu-aarch64")
        execution = run_process((qemu, str(binary)), private_materials, "QEMU OCSP vector run")
        require(execution.returncode == 0, "QEMU OCSP vector run failed")
        count = parse_test_count(execution.stdout + b"\n" + execution.stderr)
        require(count == 4, f"expected exactly 4 OpenSSL issuer tests under QEMU, got {count}")
        print("PASS QEMU OpenSSL OCSP Zig tests: 4/4 issuer suites; 24 signed response vectors")

    if args.target == "x86_64-windows":
        destination = validate_emit_bin(args.emit_bin)
        require(destination is not None, "--target x86_64-windows requires --emit-bin")
        windows_command = [
            args.zig, "test", "--test-no-exec", "--test-filter", "OpenSSL", "--stack", "67108864",
            "--cache-dir", str(cache), "--global-cache-dir", str(global_cache),
            "-target", "x86_64-windows", f"-O{args.optimize}",
            "--dep", "onyx_server", f"-Mroot={probe}",
            "-target", "x86_64-windows", f"-O{args.optimize}", "-Monyx_server=src/root.zig",
            f"-femit-bin={destination}",
        ]
        result = run_process(windows_command, private_materials, "Windows OCSP test compilation")
        if result.returncode != 0:
            if destination.exists():
                destination.unlink()
            raise HarnessFailure("Windows OCSP test compilation failed")
        check_no_private_output(destination.read_bytes(), private_materials)
        print(f"PASS Windows OCSP test binary compiled: {destination.relative_to(ROOT)}; host run required")
    return 0


def handle_sigterm(_signum: int, _frame: object) -> None:
    raise KeyboardInterrupt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl", help="OpenSSL 3.5.x or 4.x executable")
    parser.add_argument("--zig", default="zig", help="Zig compiler executable")
    parser.add_argument("--armor", help="optional built Armor CLI executable for loopback OCSP replay")
    parser.add_argument("--optimize", required=True, choices=("Debug", "ReleaseSafe"))
    parser.add_argument("--qemu", help="optional qemu-aarch64 executable")
    parser.add_argument("--target", choices=("x86_64-windows",))
    parser.add_argument("--emit-bin", help="new Windows test binary destination under the repository")
    args = parser.parse_args()
    require((args.target == "x86_64-windows") == (args.emit_bin is not None),
            "--target x86_64-windows and --emit-bin must be supplied together")
    args.openssl = resolve_executable(args.openssl, "OpenSSL")
    args.zig = resolve_executable(args.zig, "Zig")
    if args.armor is not None:
        args.armor = resolve_executable(args.armor, "Armor CLI")
    if args.qemu:
        args.qemu = resolve_executable(args.qemu, "qemu-aarch64")
    os.environ["OPENSSL_CONF"] = os.devnull
    env = dict(os.environ)
    old_umask = os.umask(0o077)
    try:
        version = openssl_text(args.openssl, env, ROOT, "version").strip()
        require(OPENSSL_VERSION.match(version) is not None,
                "Armor OCSP interop requires a supported OpenSSL 3.5.x or 4.x release")
        SCRATCH.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="armor-quic-status-", dir=SCRATCH) as name:
            work = Path(name)
            work.chmod(0o700)
            vectors = work / "ocsp-vectors"
            vectors.mkdir(mode=0o700)
            private_materials: list[bytes] = []
            case_dirs: list[Path] = []
            for folder, algorithm, key_id in ISSUERS:
                case, ca_der, leaf_der, secrets = mint_issuer(args.openssl, env, vectors, folder, algorithm)
                case_dirs.append(case)
                private_materials.extend(secrets)
                print(f"PUBLIC issuer={folder} key_id=0x{key_id:04x} statuses=6 sha256={public_digest(case)}")
                require(ca_der and leaf_der, "generated public certificate DER is empty")
            write_hash_manifest(vectors, case_dirs)
            if args.armor is not None:
                run_armor_replay(args.armor, case_dirs, private_materials, args.openssl)
            compile_and_run(args, work, private_materials)
        print(f"PASS {version}: {args.optimize} OCSP status interop; temporary private keys removed")
    finally:
        os.umask(old_umask)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_sigterm)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("FAIL Armor QUIC status interop: interrupted; temporary material was removed")
    except HarnessFailure as exc:
        sys.exit(f"FAIL Armor QUIC status interop: {exc}")
