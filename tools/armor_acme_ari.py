# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only RFC 9773 ACME Renewal Information check against the local Pebble fixture.

Issues exactly two HTTPS GETs (directory, renewalInfo) to a pinned loopback API:
no proxies, no redirects, no logging. Failures never carry the CertID.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import ssl
import stat
import subprocess
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

API_HOST = "127.83.11.41"
RETRY_AFTER = 21600  # Pebble fixture value, enforced exactly
MAX_FILE = MAX_BODY = 64 * 1024
MAX_OUT = 16 * 1024
TIMEOUT = 10

_AKI = re.compile(
    r"Authority Key Identifier:[ \t]*\n[ \t]+(?:keyid:)?"
    r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})*)[ \t]*$",
    re.M,
)
_SERIAL = re.compile(r"^serial=([0-9A-Fa-f]+)[ \t]*$", re.M)
_SEG = re.compile(r"[A-Za-z0-9._~-]+")
_STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)")


class AriError(RuntimeError):
    """Generic ARI failure; messages never include the CertID."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _check_file(path: Path) -> None:
    try:
        st = path.stat()
    except OSError:
        raise AriError("input file unreadable") from None
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_FILE:
        raise AriError("input is not a small regular file")


def _serial_octets(hexstr: str) -> bytes:
    """DER INTEGER content octets from openssl's sign-less hex serial."""
    if not re.fullmatch(r"[0-9a-fA-F]{1,42}", hexstr):
        raise AriError("unusable serial")
    data = bytes.fromhex(hexstr if len(hexstr) % 2 == 0 else "0" + hexstr)
    if data[0] == 0:  # zero or non-minimal
        raise AriError("unusable serial")
    if data[0] & 0x80:
        data = b"\x00" + data
    if len(data) > 21:
        raise AriError("serial too long")
    return data


def _date(text: str, name: str) -> datetime:
    m = re.search(rf"^{name}=(\d{{4}}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)Z[ \t]*$", text, re.M)
    if not m:
        raise AriError("leaf validity unparsable")
    try:
        return datetime.fromisoformat(f"{m[1]}T{m[2]}+00:00")
    except ValueError:
        raise AriError("leaf validity unparsable") from None


def _leaf_info(ssl_bin: str, leaf: Path) -> tuple[str, datetime, datetime]:
    cmd = [ssl_bin, "x509", "-in", str(leaf), "-noout", "-serial",
           "-ext", "authorityKeyIdentifier", "-dateopt", "iso_8601", "-dates"]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=TIMEOUT, check=False,
                              env={"PATH": os.environ.get("PATH", "")})
        text = proc.stdout.decode("ascii")
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        raise AriError("openssl x509 failed") from None
    if proc.returncode != 0 or len(proc.stdout) > MAX_OUT:
        raise AriError("openssl x509 failed")
    aki, serial = _AKI.search(text), _SERIAL.search(text)
    if not aki or not serial:
        raise AriError("leaf identifiers unparsable")
    key = bytes.fromhex(aki[1].replace(":", ""))
    if not 1 <= len(key) <= 64:
        raise AriError("authority key identifier length")
    certid = f"{_b64(key)}.{_b64(_serial_octets(serial[1]))}"
    return certid, _date(text, "notBefore"), _date(text, "notAfter")


def _get(ctx: ssl.SSLContext, host: str, port: int, path: str) -> tuple[str, str | None, bytes]:
    conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ctx)
    try:
        conn.request("GET", path, headers={
            "Accept": "application/json",
            "User-Agent": "Armor-ACME-Interop/1",
        })
        resp = conn.getresponse()
        body = resp.read(MAX_BODY + 1)
        status = resp.status
        ctype, retry = resp.getheader("Content-Type") or "", resp.getheader("Retry-After")
    except (OSError, http.client.HTTPException):
        raise AriError("ARI request failed") from None
    finally:
        conn.close()
    endpoint = "directory" if path == "/dir" else "renewalInfo"
    if status != 200:
        raise AriError(f"Pebble {endpoint} returned HTTP {status}")
    if len(body) > MAX_BODY:
        raise AriError(f"oversized Pebble {endpoint} response")
    return ctype, retry, body


def _json(body: bytes) -> dict:
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):
        raise AriError("response is not JSON") from None
    if not isinstance(obj, dict):
        raise AriError("response is not an object")
    return obj


def _renewal_base(directory: dict, host: str, port: int) -> str:
    url = directory.get("renewalInfo")
    if not isinstance(url, str) or "?" in url or "#" in url or not url.isascii() or any(ord(c) <= 32 for c in url):
        raise AriError("bad renewalInfo URL")
    try:
        parts = urlsplit(url)
        url_port = parts.port
    except ValueError:
        raise AriError("bad renewalInfo URL") from None
    if (parts.scheme != "https" or parts.hostname != host or url_port != port
            or parts.username is not None or parts.password is not None or "@" in parts.netloc):
        raise AriError("renewalInfo URL not pinned to the API")
    segs = parts.path.removesuffix("/").split("/")
    if segs[0] != "" or len(segs) < 2 or not all(
            _SEG.fullmatch(s) and s not in (".", "..") for s in segs[1:]):
        raise AriError("bad renewalInfo path")
    return "/".join(segs)


def _stamp(value: object) -> datetime:
    m = _STAMP.fullmatch(value) if isinstance(value, str) else None
    if not m:
        raise AriError("bad window timestamp")
    tz = "+00:00" if m[3] == "Z" else m[3]
    try:
        return datetime.fromisoformat(f"{m[1]}.{(m[2] or '0')[:6].ljust(6, '0')}{tz}")
    except ValueError:
        raise AriError("bad window timestamp") from None


def _check_window(doc: dict, not_before: datetime, not_after: datetime) -> None:
    window = doc.get("suggestedWindow")
    if not isinstance(window, dict):
        raise AriError("missing suggestedWindow")
    start, end = _stamp(window.get("start")), _stamp(window.get("end"))
    if not not_before <= start < end <= not_after:
        raise AriError("suggestedWindow outside leaf validity")
    if not isinstance(doc.get("explanationURL", ""), str):  # type-checked, never fetched
        raise AriError("bad explanationURL")


def evaluate(ssl_bin: str, api_host: str, api_port: int, api_cert: Path, leaf_path: Path) -> str:
    """Return the leaf's CertID after validating the pinned API's renewalInfo."""
    if (api_host != API_HOST or type(api_port) is not int or not 1 <= api_port <= 65535
            or not isinstance(ssl_bin, str) or not ssl_bin):
        raise AriError("invalid ARI endpoint")
    _check_file(Path(api_cert))
    _check_file(Path(leaf_path))
    certid, not_before, not_after = _leaf_info(ssl_bin, Path(leaf_path))
    try:
        ctx = ssl.create_default_context(cafile=str(api_cert))
    except (OSError, ssl.SSLError):
        raise AriError("API trust anchor unusable") from None
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    _, _, body = _get(ctx, api_host, api_port, "/dir")
    base = _renewal_base(_json(body), api_host, api_port)
    ctype, retry, body = _get(ctx, api_host, api_port, f"{base}/{certid}")
    if ctype.split(";")[0].strip().lower() != "application/json":
        raise AriError("unexpected content type")
    if retry != str(RETRY_AFTER):
        raise AriError("unexpected Retry-After")
    _check_window(_json(body), not_before, not_after)
    return certid
