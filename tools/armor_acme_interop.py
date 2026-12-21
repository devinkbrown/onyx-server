#!/usr/bin/env python3
"""Exercise local ACME challenge profiles against Pebble.

    python3 -B tools/armor_acme_interop.py /path/to/onyx-server /path/to/armor \
        --pebble /path/to/pebble --challtestsrv /path/to/pebble-challtestsrv
    python3 -B tools/armor_acme_interop.py /path/to/onyx-server /path/to/armor \
        --challenge http-01 --pebble /path/to/pebble

The default runs tls-alpn-01, http-01 and dns-01. Pebble binaries can be found
on PATH or supplied explicitly. All generated certificates, keys, configs and
logs live in a private temporary directory below this repository's .zig-cache.
Every network target is loopback.
"""

from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from armor_pq_interop import address, check, check_diagnostic, process, run, run_json

ROOT = Path(__file__).resolve().parents[1]
API_HOST = "127.83.11.41"
DOMAIN = "localhost"
GROUP = "X25519MLKEM768"
GROUP_ID = 4588
CHALLENGES = ("tls-alpn-01", "http-01", "dns-01")
PEBBLE_VALIDITY_SECONDS = 3_888_000
EVIDENCE_TIMEOUT = 90.0
ARI_ROUTE_LOG = "GET /draft-ietf-acme-ari-03/renewalInfo/ -> calling handler()"


def port() -> int:
    return int(address().rsplit(":", 1)[1])


def first_certificate_pem(path: Path) -> str:
    contents = path.read_text(encoding="ascii")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = contents.find(begin)
    finish = contents.find(end, start + len(begin)) if start >= 0 else -1
    check(start >= 0 and finish >= 0, "certificate file has no complete PEM leaf")
    return contents[start : finish + len(end)] + "\n"


def certificate_der(path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(first_certificate_pem(path))


def generate_initial_certificates(ssl_bin: str, api_cert: Path, api_key: Path,
                                  leaf_cert: Path, leaf_key: Path) -> None:
    for cert, key, subject_alt in (
        (api_cert, api_key, f"IP:{API_HOST}"),
        (leaf_cert, leaf_key, f"DNS:{DOMAIN}"),
    ):
        run(
            ssl_bin,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "2",
            "-subj",
            f"/CN={DOMAIN}",
            "-addext",
            f"subjectAltName={subject_alt}",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=serverAuth",
        )


def pebble_config(path: Path, api_port: int, management_port: int,
                  http_port: int, tls_port: int, api_cert: Path, api_key: Path,
                  issuer: str) -> None:
    document = {
        "pebble": {
            "listenAddress": f"{API_HOST}:{api_port}",
            "managementListenAddress": f"{API_HOST}:{management_port}",
            "certificate": str(api_cert),
            "privateKey": str(api_key),
            "httpPort": http_port,
            "tlsPort": tls_port,
            "keyAlgorithm": issuer,
            "profiles": {
                "default": {
                    "description": "local-interop",
                    "validityPeriod": PEBBLE_VALIDITY_SECONDS,
                }
            },
        }
    }
    path.write_text(json.dumps(document, separators=(",", ":")), encoding="ascii")


def make_dns_hook(path: Path, management_address: str, operations_path: Path) -> None:
    path.write_text(
        f"#!{sys.executable} -B\n"
        "import json, sys, urllib.request\n"
        "operation, host, value = sys.argv[1:]\n"
        "if operation not in ('add', 'del') or host.rstrip('.') != '_acme-challenge.localhost' or not value:\n"
        "    raise SystemExit(2)\n"
        "payload = {'host': host.rstrip('.') + '.'}\n"
        "if operation == 'add': payload['value'] = value\n"
        f"request = urllib.request.Request('http://{management_address}/' + ('set-txt' if operation == 'add' else 'clear-txt'),\n"
        "    data=json.dumps(payload).encode('ascii'), headers={'Content-Type': 'application/json'})\n"
        "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "with opener.open(request, timeout=3) as response:\n"
        "    if response.status != 200: raise SystemExit(3)\n"
        f"with open({str(operations_path)!r}, 'a', encoding='ascii') as log: log.write(operation + '\\n')\n",
        encoding="ascii",
    )
    path.chmod(0o700)


def server_config(path: Path, *, irc_port: int, tls_port: int, metrics_port: int,
                  http_port: int, api_port: int, api_cert: Path, account_key: Path,
                  mode: str, renew_before_days: int, dns_hook: Path | None,
                  renewal_info: bool = False, check_interval: str = "12s") -> None:
    lines = [
        "[node]",
        "id = 1",
        "[limits]",
        "num_shards = 1",
        "[listen]",
        'host = "127.0.0.1"',
        f"irc = {irc_port}",
        "[tls]",
        "enabled = true",
        f"port = {tls_port}",
        f'cert_path = "{path.parent / "leaf.pem"}"',
        f'key_path = "{path.parent / "leaf.key"}"',
        f'dns_name = "{DOMAIN}"',
        "enable_tls12 = false",
        "require_hybrid_kex = true",
        'alpn = ["irc"]',
        "[acme]",
        "enabled = true",
        f'directory_url = "https://{API_HOST}:{api_port}/dir"',
        f'domain = "{DOMAIN}"',
        f"renew_before_days = {renew_before_days}",
        f"renewal_info = {str(renewal_info).lower()}",
        f'check_interval = "{check_interval}"',
        f'challenge = "{mode}"',
        f"challenge_port = {http_port}",
        f'ca_bundle_path = "{api_cert}"',
        f'account_key_path = "{account_key}"',
        "debug = false",
        "[stats]",
        'interval = "500ms"',
        "[metrics]",
        'bind = "127.0.0.1"',
        f"listen = {metrics_port}",
    ]
    if dns_hook is not None:
        stats = lines.index("[stats]")
        lines[stats:stats] = (f'dns_hook = "{dns_hook}"', 'dns_propagation_delay = "100ms"')
    path.write_text("\n".join(lines) + "\n", encoding="ascii")


def wait_for_root(ssl_bin: str, pebble_proc, api_cert: Path, management_port: int,
                  root_path: Path) -> str:
    context = ssl.create_default_context(cafile=str(api_cert))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    url = f"https://{API_HOST}:{management_port}/roots/0"
    root_bytes = None
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=2) as response:
                check(response.status == 200, "Pebble root endpoint returned a non-200 status")
                root_bytes = response.read(1024 * 1024 + 1)
                break
        except (OSError, urllib.error.URLError, TimeoutError):
            if pebble_proc.poll() is not None:
                raise RuntimeError("Pebble exited before its pinned root became available")
            time.sleep(0.1)
    check(root_bytes is not None and 0 < len(root_bytes) <= 1024 * 1024,
          "Pebble did not provide a bounded test root")
    root_path.write_bytes(root_bytes)
    run(ssl_bin, "verify", "-CAfile", root_path, root_path, expect=("OK",))
    return hashlib.sha256(certificate_der(root_path)).hexdigest()


def wait_renewal(log_path: Path, server_proc, marker: str, timeout: float = EVIDENCE_TIMEOUT) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        contents = log_path.read_text(errors="replace") if log_path.exists() else ""
        if marker in contents:
            check(server_proc.poll() is None, "daemon exited after ACME renewal evidence")
            return contents
        if server_proc.poll() is not None:
            raise RuntimeError("daemon exited before ACME renewal evidence")
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for ACME renewal marker: {marker}")


def wait_served_identity(tls_port: int, root_path: Path, leaf_path: Path,
                         timeout: float = 6.0) -> bool:
    expected_der = certificate_der(leaf_path)
    context = ssl.create_default_context(cafile=str(root_path))
    context.set_alpn_protocols(["irc"])
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", tls_port), timeout=2) as tcp:
                with context.wrap_socket(tcp, server_hostname=DOMAIN) as secure:
                    if (secure.getpeercert(binary_form=True) == expected_der and
                            secure.selected_alpn_protocol() == "irc"):
                        return True
        except (OSError, ssl.SSLError):
            time.sleep(0.1)
    return False


def check_armor_session(armor: Path, root_path: Path, tls_port: int, issuer: str) -> None:
    args = [
        armor,
        "s_client",
        "-connect",
        f"127.0.0.1:{tls_port}",
        "-CAfile",
        root_path,
        "-servername",
        DOMAIN,
        "-groups",
        GROUP,
        "-alpn",
        "irc",
    ]
    if issuer == "mldsa":
        args.append("-require-mldsa-issuers")
    args.append("-json")
    report = run_json(*args)
    check(report.get("schema_version") == 1 and report.get("protocol") == "TLSv1.3",
          "unexpected verified Armor session schema", repr(report))
    group = report.get("group")
    check(type(group) is dict and (group.get("name"), group.get("id")) == (GROUP, GROUP_ID),
          "active certificate probe did not use the exact hybrid group", repr(group))
    check(report.get("proof_source") == "x509" and report.get("alpn") == "irc",
          "active certificate probe did not verify X.509 with ALPN irc", repr(report))
    signature = report.get("peer_signature")
    check(type(signature) is dict and (signature.get("name"), signature.get("id")) ==
          ("ecdsa_secp256r1_sha256", 0x0403), "unexpected ACME leaf proof", repr(signature))
    certificate = report.get("certificate")
    issuer_signature_ids = [0x0905, 0x0905] if issuer == "mldsa" else [0x0403, 0x0403]
    check(type(certificate) is dict and certificate.get("presented_count") == 2 and
          certificate.get("backend") == "native" and
          certificate.get("issuer_signature_ids") == issuer_signature_ids,
          "unexpected issued certificate observation", repr(certificate))


def check_challenge_withdrawn(armor: Path, root_path: Path, tls_port: int) -> None:
    result = subprocess.run(
        (
            str(armor),
            "s_client",
            "-connect",
            f"127.0.0.1:{tls_port}",
            "-CAfile",
            str(root_path),
            "-servername",
            DOMAIN,
            "-groups",
            GROUP,
            "-alpn",
            "acme-tls/1",
            "-json",
        ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
        text=True,
    )
    diagnostic = check_diagnostic(result)
    check(diagnostic.get("stage") == "handshake" and
          diagnostic.get("class") in ("peer_refusal", "protocol"),
          "TLS-ALPN challenge still selected after issuance", result.stderr)


def check_http_challenge_withdrawn(http_port: int, log_path: Path) -> None:
    check("renewal wrote certs" in log_path.read_text(errors="replace"),
          "HTTP-01 withdrawal check ran before the issuance completion log")
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", http_port), timeout=1):
                raise RuntimeError("HTTP-01 listener still accepts connections after issuance")
        except ConnectionRefusedError:
            return
        except socket.timeout as exc:
            raise RuntimeError("could not confirm HTTP-01 listener shutdown") from exc
        time.sleep(0.1)
    raise RuntimeError("HTTP-01 listener did not shut down after issuance")


def metrics_value(opener, metrics_port: int) -> int:
    url = f"http://127.0.0.1:{metrics_port}/metrics"
    with opener.open(url, timeout=3) as response:
        metrics = response.read(1024 * 1024 + 1).decode("ascii", errors="strict")
    check(len(metrics) <= 1024 * 1024, "metrics response exceeded its bound")
    match = re.search(
        r'(?m)^onyx_tls_outbound_handshakes_total\{service="acme",proof_source="x509"\} ([0-9]+)$',
        metrics,
    )
    check(match is not None, "missing verified ACME outbound TLS metric")
    return int(match.group(1))


def wait_metrics(opener, metrics_port: int, minimum: int) -> int:
    deadline = time.monotonic() + 12
    last = 0
    while time.monotonic() < deadline:
        last = metrics_value(opener, metrics_port)
        if last >= minimum:
            return last
        time.sleep(0.1)
    raise RuntimeError(f"ACME X.509 handshake metric stayed below {minimum} (last={last})")


def verify_issued_identity(ssl_bin: str, cert_path: Path, key_path: Path,
                           root_path: Path) -> tuple[bytes, bytes]:
    run(ssl_bin, "verify", "-show_chain", "-CAfile", root_path, "-untrusted", cert_path,
        "-verify_hostname", DOMAIN, cert_path, expect=("OK",))
    cert_public = run(ssl_bin, "x509", "-in", cert_path, "-pubkey", "-noout")
    key_public = run(ssl_bin, "pkey", "-in", key_path, "-pubout")
    check(cert_public == key_public, "issued leaf does not match the replacement private key")
    return cert_path.read_bytes(), key_path.read_bytes()


def certificate_not_after_unix(ssl_bin: str, cert_path: Path) -> int:
    try:
        result = subprocess.run(
            (ssl_bin, "x509", "-in", str(cert_path), "-noout", "-enddate"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            env={"PATH": os.environ.get("PATH", "")},
        )
        output = result.stdout.decode("ascii").strip()
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        raise RuntimeError("could not read issued leaf expiry") from None
    if result.returncode != 0 or len(output) > 128 or not output.startswith("notAfter="):
        raise RuntimeError("could not read issued leaf expiry")
    try:
        return int(ssl.cert_time_to_seconds(output.removeprefix("notAfter=")))
    except (OverflowError, ValueError):
        raise RuntimeError("issued leaf expiry was not parseable") from None


def local_certificate_id(ssl_bin: str, cert_path: Path) -> str:
    """Derive a CertID locally with the advisory helper; perform no network I/O."""
    try:
        from armor_acme_ari import _leaf_info
    except ImportError as exc:
        raise RuntimeError("daemon ARI check requires tools/armor_acme_ari.py") from exc
    cert_id, _, _ = _leaf_info(ssl_bin, cert_path)
    return cert_id


def check_private_mode(path: Path, description: str) -> None:
    check(path.is_file(), f"missing {description}")
    check(stat.S_IMODE(path.stat().st_mode) & 0o077 == 0,
          f"{description} is accessible to group or other users")


def dns_operations(path: Path) -> list[str]:
    if not path.exists():
        return []
    return path.read_text(encoding="ascii").splitlines()


def write_config_for_threshold(config_path: Path, *, irc_port: int, tls_port: int,
                               metrics_port: int, http_port: int, api_port: int,
                               api_cert: Path, account_key: Path, mode: str,
                               renew_before_days: int, dns_hook: Path | None,
                               renewal_info: bool = False, check_interval: str = "12s") -> None:
    server_config(
        config_path,
        irc_port=irc_port,
        tls_port=tls_port,
        metrics_port=metrics_port,
        http_port=http_port,
        api_port=api_port,
        api_cert=api_cert,
        account_key=account_key,
        mode=mode,
        renew_before_days=renew_before_days,
        dns_hook=dns_hook,
        renewal_info=renewal_info,
        check_interval=check_interval,
    )


def set_pebble_renewal_window(api_cert: Path, management_port: int, leaf_cert: Path,
                              start: datetime, end: datetime) -> None:
    """Set one local Pebble certificate's ARI response through its pinned admin API."""
    check(1 <= management_port <= 65535 and start < end,
          "invalid local Pebble renewal fixture parameters")
    window = {
        "suggestedWindow": {
            "start": start.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "end": end.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        }
    }
    payload = json.dumps({
        "Certificate": first_certificate_pem(leaf_cert),
        "ARIResponse": json.dumps(window, separators=(",", ":")),
    }, separators=(",", ":")).encode("ascii")
    try:
        context = ssl.create_default_context(cafile=str(api_cert))
        request = urllib.request.Request(
            f"https://{API_HOST}:{management_port}/set-renewal-info/",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Armor-ACME-Interop/1",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )
        with opener.open(request, timeout=3) as response:
            check(response.status == 200, "local Pebble rejected its renewal fixture")
            check(len(response.read(64 * 1024 + 1)) <= 64 * 1024,
                  "local Pebble renewal fixture response exceeded its bound")
    except (OSError, ssl.SSLError, urllib.error.URLError, TimeoutError):
        raise RuntimeError("local Pebble renewal fixture request failed") from None


def pebble_ari_read_count(log_path: Path) -> int:
    contents = log_path.read_text(errors="replace") if log_path.exists() else ""
    return contents.count(ARI_ROUTE_LOG)


def wait_for_log_count(log_path: Path, server_proc, marker: str, count: int,
                       timeout: float = EVIDENCE_TIMEOUT) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        contents = log_path.read_text(errors="replace") if log_path.exists() else ""
        if contents.count(marker) >= count:
            check(server_proc.poll() is None, "daemon exited before ACME scheduler evidence")
            return contents
        if server_proc.poll() is not None:
            raise RuntimeError("daemon exited before ACME scheduler evidence")
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for ACME scheduler evidence")


def check_no_cert_id_in_log(contents: str, cert_ids: tuple[str, ...], reason: str) -> None:
    lowered = contents.lower()
    check(all(cert_id not in contents for cert_id in cert_ids) and
          "renewalinfo/" not in lowered and "replaces" not in lowered, reason)


def run_daemon_ari_check(daemon: Path, armor: Path, ssl_bin: str, mode: str,
                         issuer: str, dns_hook: Path | None, *, config_path: Path,
                         daemon_log: Path, pebble_log: Path, operations_path: Path,
                         api_cert: Path,
                         management_port: int, leaf_cert: Path, leaf_key: Path,
                         account_key: Path, root_cert: Path, irc_port: int,
                         tls_port: int, metrics_port: int, http_port: int,
                         api_port: int, previous_cert: bytes, previous_key: bytes,
                         account_bytes: bytes) -> tuple[bytes, bytes, str]:
    """Exercise scheduler caching and an early renewal from a past Pebble window."""
    write_config_for_threshold(
        config_path,
        irc_port=irc_port,
        tls_port=tls_port,
        metrics_port=metrics_port,
        http_port=http_port,
        api_port=api_port,
        api_cert=api_cert,
        account_key=account_key,
        mode=mode,
        renew_before_days=1,
        dns_hook=dns_hook,
        renewal_info=True,
        check_interval="2s",
    )
    check(certificate_not_after_unix(ssl_bin, leaf_cert) - int(time.time()) > 86400,
          "daemon ARI check requires the new 45-day leaf to exceed the one-day local threshold")
    previous_cert_id = local_certificate_id(ssl_bin, leaf_cert)

    initial_ari_reads = pebble_ari_read_count(pebble_log)
    with process(daemon_log, daemon, config_path) as server:
        scheduler_log = wait_for_log_count(
            daemon_log, server, "acme renewal advisory accepted", 1
        )
        scheduler_log = wait_for_log_count(
            daemon_log, server, "acme renewal not due", 2
        )
        check(scheduler_log.count("acme renewal advisory accepted") == 1,
              "daemon accepted more than one ARI advisory before its retry window")
        check(scheduler_log.count("acme renewal not due") == 2,
              "daemon did not complete exactly two not-due scheduler checks")
        check_no_cert_id_in_log(scheduler_log, (previous_cert_id,), "daemon logged an ACME CertID")
        check(pebble_ari_read_count(pebble_log) == initial_ari_reads + 1,
              "daemon re-polled ARI before its Retry-After window")
        check(leaf_cert.read_bytes() == previous_cert and leaf_key.read_bytes() == previous_key,
              "not-due scheduler checks changed the leaf or private key")
        check(account_key.read_bytes() == account_bytes,
              "not-due scheduler checks changed the account key")
        if mode == "dns-01":
            check(dns_operations(operations_path) == ["add", "del"] * 2,
                  "not-due scheduler checks changed DNS hook operations")
        check(server.poll() is None, "daemon exited during not-due scheduler checks")

    now = datetime.now(timezone.utc)
    set_pebble_renewal_window(
        api_cert,
        management_port,
        leaf_cert,
        now - timedelta(hours=2),
        now - timedelta(hours=1),
    )
    past_window_ari_reads = pebble_ari_read_count(pebble_log)
    with process(daemon_log, daemon, config_path) as server:
        renewal_log = wait_renewal(daemon_log, server, "renewal wrote certs")
        check(renewal_log.count("renewal wrote certs") == 1,
              "past ARI window did not produce exactly one certificate renewal")
        renewal_log = wait_for_log_count(
            daemon_log, server, "acme renewal advisory accepted", 2
        )
        check(renewal_log.count("acme renewal advisory accepted") == 2,
              "daemon did not fetch advice for the replacement leaf")
        issued_cert, issued_key = verify_issued_identity(ssl_bin, leaf_cert, leaf_key, root_cert)
        issued_cert_id = local_certificate_id(ssl_bin, leaf_cert)
        check_no_cert_id_in_log(
            renewal_log,
            (previous_cert_id, issued_cert_id),
            "daemon logged an ACME CertID",
        )
        check(issued_cert != previous_cert,
              "past ARI window did not replace the leaf below the local threshold")
        check(issued_key != previous_key, "past ARI window did not rotate the leaf key")
        check(issued_cert_id != previous_cert_id,
              "past ARI renewal did not issue a new certificate identifier")
        check(account_key.read_bytes() == account_bytes,
              "past ARI renewal changed the persistent account key")
        check_private_mode(leaf_key, "issued leaf private key")
        check_private_mode(account_key, "ACME account private key")
        check(wait_served_identity(tls_port, root_cert, leaf_cert),
              "past ARI renewal was not served by the TLS listener")
        check_armor_session(armor, root_cert, tls_port, issuer)
        check(pebble_ari_read_count(pebble_log) == past_window_ari_reads + 2,
              "daemon did not query the past window and replacement leaf advice after restart")
        if mode == "dns-01":
            check(dns_operations(operations_path) == ["add", "del"] * 3,
                  "past-window renewal did not add and remove one DNS record")
        check(server.poll() is None, "daemon exited after past-window renewal")

    check(leaf_cert.read_bytes() == issued_cert and leaf_key.read_bytes() == issued_key,
          "active identity changed again after past-window daemon shutdown")
    check(account_key.read_bytes() == account_bytes,
          "account key changed after past-window daemon shutdown")
    write_config_for_threshold(
        config_path,
        irc_port=irc_port,
        tls_port=tls_port,
        metrics_port=metrics_port,
        http_port=http_port,
        api_port=api_port,
        api_cert=api_cert,
        account_key=account_key,
        mode=mode,
        renew_before_days=60,
        dns_hook=dns_hook,
        renewal_info=True,
        check_interval="2s",
    )
    print(f"PASS {mode}: daemon honored ARI with a one-day threshold and renewed on a past window")
    return issued_cert, issued_key, issued_cert_id


def run_profile(daemon: Path, armor: Path, pebble: Path, challtestsrv: Path,
                ssl_bin: str, mode: str, issuer: str, check_ari: bool,
                check_daemon_ari: bool) -> None:
    ari_evaluate = None
    if check_ari:
        try:
            from armor_acme_ari import evaluate as ari_evaluate
        except ImportError as exc:
            raise RuntimeError("--check-ari requires tools/armor_acme_ari.py") from exc

    cache = ROOT / ".zig-cache"
    cache.mkdir(exist_ok=True)
    old_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix=f"armor-acme-{mode}-", dir=cache) as temporary, \
                contextlib.chdir(temporary):
            work = Path(temporary)
            os.environ["TMPDIR"] = str(work)
            os.environ["PEBBLE_VA_NOSLEEP"] = "1"
            os.environ["PEBBLE_WFE_NONCEREJECT"] = "0"
            os.environ["PEBBLE_AUTHZREUSE"] = "0"
            os.environ["PEBBLE_CHAIN_LENGTH"] = "1"
            os.environ["PEBBLE_ALTERNATE_ROOTS"] = "0"
            os.environ["NO_PROXY"] = f"{API_HOST},localhost,127.0.0.1"
            os.environ["no_proxy"] = f"{API_HOST},localhost,127.0.0.1"

            api_cert, api_key = work / "api.pem", work / "api.key"
            leaf_cert, leaf_key = work / "leaf.pem", work / "leaf.key"
            root_cert = work / "root.pem"
            account_key = work / "acme-account.key.pem"
            config_path = work / "onyx.toml"
            operations_path = work / "dns-operations.log"
            daemon_ari_log = work / "daemon-ari.log"
            daemon_ari_renewal_log = work / "daemon-ari-renewal.log"
            dns_hook = work / "dns-hook.py" if mode == "dns-01" else None
            generate_initial_certificates(ssl_bin, api_cert, api_key, leaf_cert, leaf_key)
            initial_cert, initial_key = leaf_cert.read_bytes(), leaf_key.read_bytes()

            api_port, management_port = port(), port()
            http_port, tls_port = port(), port()
            irc_port, metrics_port = port(), port()
            pebble_path = work / "pebble.json"
            pebble_config(pebble_path, api_port, management_port, http_port, tls_port,
                          api_cert, api_key, issuer)

            dns_server = address() if mode == "dns-01" else None
            dns_management = address() if mode == "dns-01" else None
            if dns_hook is not None and dns_management is not None:
                make_dns_hook(dns_hook, dns_management, operations_path)

            write_config_for_threshold(
                config_path,
                irc_port=irc_port,
                tls_port=tls_port,
                metrics_port=metrics_port,
                http_port=http_port,
                api_port=api_port,
                api_cert=api_cert,
                account_key=account_key,
                mode=mode,
                renew_before_days=30,
                dns_hook=dns_hook,
            )

            metrics_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            dns_context = contextlib.nullcontext(None)
            dns_log = work / "challtestsrv.log"
            if mode == "dns-01":
                check(dns_server is not None and dns_management is not None,
                      "DNS profile lacks local challenge server addresses")
                dns_context = process(
                    dns_log,
                    challtestsrv,
                    "-http01",
                    "",
                    "-https01",
                    "",
                    "-doh",
                    "",
                    "-tlsalpn01",
                    "",
                    "-dnsserver",
                    dns_server,
                    "-management",
                    dns_management,
                )

            pebble_log = work / "pebble.log"
            daemon_log = work / "daemon.log"
            root_fingerprint = None
            previous_cert, previous_key = initial_cert, initial_key
            account_bytes = None
            ari_cert_ids: list[str] = []
            daemon_ari_cert_id = None

            with dns_context:
                pebble_args = [pebble, "-config", pebble_path]
                if dns_server is not None:
                    pebble_args.extend(("-dnsserver", dns_server))
                with process(pebble_log, *pebble_args) as ca:
                    root_fingerprint = wait_for_root(ssl_bin, ca, api_cert, management_port, root_cert)
                    opener = urllib.request.build_opener(
                        urllib.request.ProxyHandler({}),
                    )

                    for iteration, threshold in enumerate((30, 60), start=1):
                        write_config_for_threshold(
                            config_path,
                            irc_port=irc_port,
                            tls_port=tls_port,
                            metrics_port=metrics_port,
                            http_port=http_port,
                            api_port=api_port,
                            api_cert=api_cert,
                            account_key=account_key,
                            mode=mode,
                            renew_before_days=threshold,
                            dns_hook=dns_hook,
                        )
                        with process(daemon_log, daemon, config_path) as server:
                            log_text = wait_renewal(daemon_log, server, "renewal wrote certs")
                            check("renewal wrote certs" in log_text,
                                  "missing ACME issuance completion evidence")
                            issued_cert, issued_key = verify_issued_identity(
                                ssl_bin, leaf_cert, leaf_key, root_cert
                            )
                            check(issued_cert != previous_cert,
                                  "ACME issuance did not replace the active leaf certificate")
                            check(issued_key != previous_key,
                                  "ACME issuance did not replace the leaf private key")
                            check_private_mode(leaf_key, "issued leaf private key")
                            check_private_mode(account_key, "ACME account private key")
                            check(wait_served_identity(tls_port, root_cert, leaf_cert),
                                  "TLS listener did not serve the exact renewed leaf with ALPN irc")
                            check_armor_session(armor, root_cert, tls_port, issuer)
                            if ari_evaluate is not None:
                                cert_id = ari_evaluate(ssl_bin, API_HOST, api_port, api_cert, leaf_cert)
                                check(isinstance(cert_id, str) and bool(cert_id),
                                      "ARI helper did not return a public CertID string")
                                ari_cert_ids.append(cert_id)
                            check_challenge_withdrawn(armor, root_cert, tls_port)
                            if mode == "http-01":
                                check_http_challenge_withdrawn(http_port, daemon_log)
                            observed = wait_metrics(metrics_opener, metrics_port, 8)
                            check(observed >= 8, "renewal did not record verified ACME X.509 handshakes")

                            if mode == "dns-01":
                                operations = dns_operations(operations_path)
                                check(operations == ["add", "del"] * iteration,
                                      "DNS hook did not add and remove exactly one record per issuance",
                                      repr(operations))

                            current_account = account_key.read_bytes()
                            if account_bytes is None:
                                account_bytes = current_account
                            else:
                                check(current_account == account_bytes,
                                      "ACME account key changed across daemon restart")
                            check(server.poll() is None, "daemon exited after successful ACME renewal")
                            previous_cert, previous_key = issued_cert, issued_key
                        final_cycle_log = daemon_log.read_text(errors="replace")
                        check(final_cycle_log.count("renewal wrote certs") == 1,
                              "daemon cycle completed more than one ACME issuance")
                        check(leaf_cert.read_bytes() == issued_cert and leaf_key.read_bytes() == issued_key,
                              "active leaf or key changed again before daemon shutdown")
                        check(account_key.read_bytes() == account_bytes,
                              "account key changed before daemon shutdown")
                        if iteration == 1:
                            print(f"PASS {mode}: 30-day threshold issued and served a pinned-root leaf")
                        else:
                            print(f"PASS {mode}: 60-day threshold replaced leaf and key after restart; account persisted")

                    if check_daemon_ari:
                        check(account_bytes is not None, "ACME account key was not created")
                        previous_cert, previous_key, daemon_ari_cert_id = run_daemon_ari_check(
                            daemon,
                            armor,
                            ssl_bin,
                            mode,
                            issuer,
                            dns_hook,
                            config_path=config_path,
                            daemon_log=daemon_ari_log,
                            pebble_log=pebble_log,
                            operations_path=operations_path,
                            api_cert=api_cert,
                            management_port=management_port,
                            leaf_cert=leaf_cert,
                            leaf_key=leaf_key,
                            account_key=account_key,
                            root_cert=root_cert,
                            irc_port=irc_port,
                            tls_port=tls_port,
                            metrics_port=metrics_port,
                            http_port=http_port,
                            api_port=api_port,
                            previous_cert=previous_cert,
                            previous_key=previous_key,
                            account_bytes=account_bytes,
                        )

            check(root_fingerprint is not None, "pinned Pebble root was not established")
            check(hashlib.sha256(certificate_der(root_cert)).hexdigest() == root_fingerprint,
                  "pinned Pebble test root changed during issuance")
            check(account_bytes is not None, "ACME account key was not created")
            if ari_evaluate is not None:
                check(len(ari_cert_ids) == 2, "ARI check did not observe both confirmed issuances")
                check(ari_cert_ids[0] != ari_cert_ids[1],
                      "ARI CertID did not change across certificate replacement")
            if mode == "dns-01":
                operations = dns_operations(operations_path)
                expected_pairs = 3 if check_daemon_ari else 2
                check(operations == ["add", "del"] * expected_pairs,
                      "DNS hook operation history does not match completed issuances", repr(operations))

            outage_log = daemon_ari_renewal_log if check_daemon_ari else daemon_log
            with process(outage_log, daemon, config_path) as server:
                outage_text = wait_renewal(outage_log, server, "renewal failed")
                if check_daemon_ari:
                    check("renewal_info = true" in config_path.read_text(encoding="ascii") and
                          "renew_before_days = 60" in config_path.read_text(encoding="ascii"),
                          "outage did not retain enabled ARI with the forced local threshold")
                    check("acme renewal advisory accepted" not in outage_text,
                          "local threshold did not bypass ARI advice during outage")
                    check_no_cert_id_in_log(
                        outage_text,
                        (daemon_ari_cert_id,),
                        "daemon logged an ACME CertID",
                    )
                check(server.poll() is None, "daemon exited after local CA became unavailable")
                check(leaf_cert.read_bytes() == previous_cert and leaf_key.read_bytes() == previous_key,
                      "CA outage changed the active leaf or private key")
                check(account_key.read_bytes() == account_bytes,
                      "CA outage changed the persistent account key")
                check(wait_served_identity(tls_port, root_cert, leaf_cert),
                      "CA outage changed the exact verified serving identity")
                check_armor_session(armor, root_cert, tls_port, issuer)
                check_private_mode(leaf_key, "active leaf private key")
                check_private_mode(account_key, "ACME account private key")
                if mode == "dns-01":
                    operations = dns_operations(operations_path)
                    expected_pairs = 3 if check_daemon_ari else 2
                    check(operations == ["add", "del"] * expected_pairs,
                          "CA outage changed DNS hook operations", repr(operations))
            print(f"PASS {mode}: offline local CA preserved the exact serving identity and account")
            if ari_evaluate is not None:
                if not check_daemon_ari:
                    print(f"PASS {mode}: ARI CertID changed across replacement; daemon scheduling was not tested")
    finally:
        os.umask(old_umask)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    parser.add_argument("armor", type=Path)
    parser.add_argument("--pebble", type=Path, help="Pebble binary path (default: PATH lookup)")
    parser.add_argument("--challtestsrv", type=Path,
                        help="pebble-challtestsrv binary path (default: PATH lookup)")
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    parser.add_argument("--issuer", choices=("ecdsa", "mldsa"), default="ecdsa",
                        help="Pebble issuer key algorithm (default: ecdsa)")
    parser.add_argument("--check-ari", action="store_true",
                        help="check public RFC 9773 CertIDs for both confirmed issuances")
    parser.add_argument("--check-daemon-ari", action="store_true",
                        help="exercise live renewal scheduling against local Pebble ARI advice")
    parser.add_argument("--challenge", choices=CHALLENGES,
                        help="run one profile; the default runs all three profiles")
    args = parser.parse_args()
    daemon, armor = args.daemon.resolve(), args.armor.resolve()
    pebble_value = args.pebble.resolve() if args.pebble else shutil.which("pebble")
    challtestsrv_value = args.challtestsrv.resolve() if args.challtestsrv else shutil.which("pebble-challtestsrv")
    ssl_value = str(Path(args.openssl).resolve()) if "/" in args.openssl else shutil.which(args.openssl)
    check(ssl_value is not None, "OpenSSL executable is unavailable; pass --openssl or update PATH")
    ssl_bin = str(ssl_value)
    check(daemon.is_file() and os.access(daemon, os.X_OK), "daemon executable is unavailable")
    check(armor.is_file() and os.access(armor, os.X_OK), "Armor executable is unavailable")
    check(pebble_value is not None and Path(pebble_value).is_file() and os.access(pebble_value, os.X_OK),
          "Pebble executable is unavailable; add it to PATH or pass --pebble")
    pebble = Path(pebble_value).resolve()
    modes = (args.challenge,) if args.challenge else CHALLENGES
    if "dns-01" in modes:
        check(challtestsrv_value is not None and Path(challtestsrv_value).is_file() and
              os.access(challtestsrv_value, os.X_OK),
              "Pebble challenge test server executable is unavailable")
    challtestsrv = Path(challtestsrv_value).resolve() if challtestsrv_value else Path(".")
    for mode in modes:
        run_profile(daemon, armor, pebble, challtestsrv, ssl_bin, mode, args.issuer,
                    args.check_ari, args.check_daemon_ari)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.TimeoutExpired, urllib.error.URLError) as exc:
        sys.exit(f"FAIL Armor ACME interop: {exc}")
