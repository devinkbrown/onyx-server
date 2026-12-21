#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Armor TLS 1.2/1.3 OCSP-staple loopback interop against an external OpenSSL s_server."""
import argparse
import calendar
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_quic_status_interop as vec  # noqa: E402

# label, response file (None = no staple), expected refusal error (None = pass), now offset
CASES = (
    ("good", "good.der", None, 10),
    ("by-key", "by-key.der", None, 10),
    ("revoked", "revoked.der", "CertificateRevoked", 10),
    ("unknown", "unknown.der", "BadCertificate", 10),
    ("no-next", "no-next.der", "BadCertificate", 10),
    ("other-serial", "other-serial.der", "BadCertificate", 10),
    ("late", "good.der", "BadCertificate", 7200),
    ("absent", None, "BadCertificate", 10),
)
# Public-only delegated OCSP responder fixtures (P-256 delegates signed by the existing CA).

DELEGATED_CASES = (
    ("d-byname", "d-byname.der", None, 10),
    ("d-bykey", "d-bykey.der", None, 10),
    ("d-revoked", "d-revoked.der", "CertificateRevoked", 10),
    ("d-no-eku", "d-no-eku.der", "BadCertificate", 10),
    ("d-omitted", "d-omitted.der", "BadCertificate", 10),
    ("d-dlg-expired", "d-dlg-expired.der", "BadCertificate", 90_000),
)

# signer name -> (serial, certificate days, has OCSPSigning EKU)
_DELEGATE_SIGNERS = {
    "good": (0x50, 2, True),
    "noeku": (0x51, 2, False),
    "short": (0x52, 1, True),
}

# label -> (signer, index mode, extra ocsp args, delegate expected in response)
_DELEGATE_PLAN = {
    "d-byname": ("good", "good", (), True),
    "d-bykey": ("good", "good", ("-resp_key_id",), True),
    "d-revoked": ("good", "revoked", (), True),
    "d-no-eku": ("noeku", "good", (), True),
    "d-omitted": ("good", "good", ("-resp_no_certs",), False),
    "d-dlg-expired": ("short", "good", (), True),
}

_DELEGATE_CLOCK = 90_000


def _gmt_epoch(text):
    try:
        return calendar.timegm(time.strptime(text.strip(), "%b %d %H:%M:%S %Y GMT"))
    except ValueError:
        raise vec.HarnessFailure("OpenSSL printed an unparseable UTC timestamp") from None


def _cert_dates(ctx, private, path):
    text = vec.openssl_text(ctx.openssl, ctx.env, private, "x509", "-in", path, "-noout", "-dates")
    before = re.findall(r"^notBefore=(.+)$", text, re.MULTILINE)
    after = re.findall(r"^notAfter=(.+)$", text, re.MULTILINE)
    vec.require(len(before) == 1 and len(after) == 1, "certificate dates were not reported exactly once")
    return _gmt_epoch(before[0]), _gmt_epoch(after[0])


def _response_update_times(ctx, private, path, signer=None, by_key=False):
    text = vec.openssl_text(ctx.openssl, ctx.env, private, "ocsp", "-respin", path, "-noverify", "-text")
    if signer is not None:
        _check_responder_id(text, signer, by_key)
    return _update_times(text, "This Update")


def _check_responder_id(text, signer, by_key):
    matches = re.findall(r"^[ \t]*Responder Id:[ \t]*(.+?)[ \t]*$", text, re.MULTILINE | re.IGNORECASE)
    vec.require(len(matches) == 1, "expected one OCSP responder identifier")
    value = matches[0]
    if by_key:
        vec.require(re.fullmatch(r"[0-9a-fA-F]{40}", value) is not None, "expected OCSP byKey")
    else:
        vec.require(re.fullmatch(r"CN\s*=\s*Armor OCSP delegate " + re.escape(signer), value) is not None,
                    "unexpected OCSP byName")


def _update_times(text, start_field):
    found = []
    for field in (start_field, "Next Update"):
        matches = re.findall(rf"^[ \t]*{field}:[ \t]*(.+?)[ \t]*$", text, re.MULTILINE)
        vec.require(len(matches) == 1, f"{field} was not reported exactly once")
        found.append(_gmt_epoch(matches[0]))
    return found[0], found[1]


def _mint_delegate_signer(ctx, private, case, name, serial, days, eku):
    key, csr, pem = f"dlg-{name}.key", f"dlg-{name}.csr", f"dlg-{name}.pem"
    req = [
        "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-subj", f"/CN=Armor OCSP delegate {name}",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
    ]
    if eku:
        req += ["-addext", "extendedKeyUsage=OCSPSigning"]
    vec.openssl_text(ctx.openssl, ctx.env, private, *req, "-keyout", key, "-out", csr)
    vec.openssl_text(
        ctx.openssl, ctx.env, private,
        "x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", hex(serial), "-days", str(days), "-copy_extensions", "copy", "-out", pem,
    )
    vec.openssl_text(ctx.openssl, ctx.env, private,
                     "x509", "-in", pem, "-outform", "DER", "-out", case / f"dlg-{name}.der")

    text = vec.openssl_text(ctx.openssl, ctx.env, private, "x509", "-in", pem, "-noout", "-text")
    vec.require("id-ecPublicKey" in text and "prime256v1" in text, f"delegate {name} is not P-256")
    vec.require("CA:FALSE" in text and "Digital Signature" in text, f"delegate {name} has wrong basic usage")
    if eku:
        vec.require("OCSP Signing" in text, f"delegate {name} lacks the OCSPSigning EKU")
    else:
        vec.require("Extended Key Usage" not in text and "OCSP Signing" not in text,
                    f"delegate {name} unexpectedly carries an EKU")
    ident = vec.openssl_text(ctx.openssl, ctx.env, private, "x509", "-in", pem, "-noout", "-serial", "-subject")
    vec.require(f"serial={serial:02X}" in ident, f"delegate {name} has an unexpected serial")
    subject = re.findall(r"^subject=(.+)$", ident, re.MULTILINE)
    vec.require(len(subject) == 1, f"delegate {name} has no unique subject")
    return subject[0].strip(), _cert_dates(ctx, private, pem)


def mint_delegates(ctx, private, case, now):
    """Create test responses before the temporary CA key is removed."""
    clock = now + _DELEGATE_CLOCK
    idents, dates = [], {}
    for name, (serial, days, eku) in _DELEGATE_SIGNERS.items():
        ident, dates[name] = _mint_delegate_signer(ctx, private, case, name, serial, days, eku)
        idents.append(ident)
    vec.require(len(set(idents)) == len(idents), "delegate subjects are not unique")
    ca_ident = vec.openssl_text(ctx.openssl, ctx.env, private, "x509", "-in", "ca.pem", "-noout", "-subject")
    vec.require(ca_ident.strip().removeprefix("subject=").strip() not in idents, "a delegate reuses the CA subject")

    # Isolate validity: only the short delegate may be expired at the late client clock.
    for name, (nb, na) in dates.items():
        vec.require(nb <= now + 10, f"delegate {name} is not yet valid at the client clock")
        if name == "short":
            vec.require(now + 10 < na < clock, "short delegate does not expire inside the test window")
        else:
            vec.require(na > clock, f"delegate {name} expires inside the test window")
    _, leaf_after = _cert_dates(ctx, private, "leaf.pem")
    vec.require(leaf_after > clock, "leaf expires inside the test window")

    expiry = vec.utc(now + 3 * 24 * 60 * 60)
    revoked_at = vec.utc(now)
    for label, resp_name, _err, _delta in DELEGATED_CASES:
        signer, mode, extra, present = _DELEGATE_PLAN[label]
        (private / "index").write_text(vec.status_index(mode, expiry, revoked_at), encoding="ascii")
        out = case / resp_name
        vec.openssl_text(
            ctx.openssl, ctx.env, private,
            "ocsp", "-index", "index", "-CA", "ca.pem",
            "-rsigner", f"dlg-{signer}.pem", "-rkey", f"dlg-{signer}.key",
            "-issuer", "ca.pem", "-serial", "0x2A", "-no_nonce", "-ndays", "2",
            *extra, "-respout", out,
        )

        response = out.read_bytes()
        delegate_der = (case / f"dlg-{signer}.der").read_bytes()
        vec.require((delegate_der in response) == present,
                    f"{label}: delegate DER presence in the response is not {present}")

        # Isolate response validity: it must outlive the late client clock.
        this_update, next_update = _response_update_times(ctx, private, out, signer, label == "d-bykey")
        vec.require(this_update <= now + 10 and next_update > clock,
                    f"{label}: response validity does not cover the client clock")

        # Positive controls only; failing verification is never asserted.
        if label == "d-no-eku":
            continue
        control = ["ocsp", "-respin", out, "-issuer", "ca.pem", "-cert", "leaf.pem",
                   "-CAfile", "ca.pem", "-no_nonce"]
        if label == "d-omitted":
            control += ["-verify_other", f"dlg-{signer}.pem"]
        checked = vec.openssl_text(ctx.openssl, ctx.env, private, *control)
        want = "revoked" if mode == "revoked" else "good"
        vec.require("Response verify OK" in checked and f": {want}" in checked,
                    f"{label}: OpenSSL positive control did not verify")


_CRL_T = 600
_CRL_N = 1500

# label, response file, expected refusal error (None = pass), now offset
CRL_CASES = (
    ("c-absent", "good.der", None, 10),
    ("c-clean", "good.der", None, _CRL_T + 10),
    ("c-unrelated", "good.der", None, _CRL_T),
    ("c-leaf", "good.der", "CertificateRevoked", _CRL_T),
    ("c-leaf-opt", "good.der", "CertificateRevoked", _CRL_T),
    ("c-future", "good.der", "BadCertificate", _CRL_T - 1),
    ("c-this", "good.der", None, _CRL_T),
    ("c-next-1", "good.der", None, _CRL_N - 1),
    ("c-stale", "good.der", "BadCertificate", _CRL_N),
    ("c-opt-future", "good.der", None, _CRL_T - 1),
    ("c-opt-stale", "good.der", None, _CRL_N),
)

# label -> (CRL file name or None, "strict" | "optional")
CRL_INPUTS = {
    "c-absent": (None, "strict"),
    "c-clean": ("clean.crl.der", "strict"),
    "c-unrelated": ("unrelated.crl.der", "strict"),
    "c-leaf": ("leaf.crl.der", "strict"),
    "c-leaf-opt": ("leaf.crl.der", "optional"),
    "c-future": ("clean.crl.der", "strict"),
    "c-this": ("clean.crl.der", "strict"),
    "c-next-1": ("clean.crl.der", "strict"),
    "c-stale": ("clean.crl.der", "strict"),
    "c-opt-future": ("clean.crl.der", "optional"),
    "c-opt-stale": ("clean.crl.der", "optional"),
}

# CRL kind -> exact revoked serials (uppercase hex)
_CRL_SERIALS = {"clean": [], "unrelated": ["2B"], "leaf": ["2A"]}

_CRL_CONFIG = (
    "[ca]\n"
    "default_ca = CA_default\n"
    "\n"
    "[CA_default]\n"
    "database = index\n"
    "crlnumber = crlnumber\n"
    "default_md = default\n"
)


def _crl_index(kind, expiry, revoked_at):
    if kind == "clean":
        return vec.status_index("unknown", expiry, revoked_at)
    if kind == "leaf":
        return vec.status_index("revoked", expiry, revoked_at)
    return f"R\t{expiry}\t{revoked_at}\t2B\tunknown\t/CN=localhost\n"


def _signature_algorithms(text):
    return set(re.findall(r"^[ \t]*Signature Algorithm:[ \t]*(\S+)[ \t]*$", text, re.MULTILINE))


def mint_crls(ctx, private, case, now):
    """Create signed CRL fixtures before the temporary CA key is removed."""
    start, end = now + _CRL_T, now + _CRL_N

    # Isolate the CRL window: the staple and the leaf must stay valid through N.
    this_update, next_update = _response_update_times(ctx, private, case / "good.der")
    vec.require(this_update <= now + 10 and next_update > end,
                "staple validity does not cover the CRL window")
    _, leaf_after = _cert_dates(ctx, private, "leaf.pem")
    vec.require(leaf_after > end, "leaf expires inside the CRL window")

    (private / "crl.cnf").write_text(_CRL_CONFIG, encoding="ascii")
    ca_text = vec.openssl_text(ctx.openssl, ctx.env, private, "x509", "-in", "ca.pem", "-noout", "-text")
    ca_algs = _signature_algorithms(ca_text)
    vec.require(len(ca_algs) == 1, "issuer signature algorithm was not reported uniquely")

    expiry = vec.utc(now + 3 * 24 * 60 * 60)
    revoked_at = vec.utc(now)
    for number, (kind, serials) in enumerate(_CRL_SERIALS.items(), 1):
        (private / "index").write_text(_crl_index(kind, expiry, revoked_at), encoding="ascii")
        (private / "crlnumber").write_text(f"{number:02X}\n", encoding="ascii")
        pem, der = f"{kind}.crl", case / f"{kind}.crl.der"
        vec.openssl_text(
            ctx.openssl, ctx.env, private,
            "ca", "-gencrl", "-config", "crl.cnf", "-keyfile", "ca.key", "-cert", "ca.pem",
            "-crl_lastupdate", vec.utc(start), "-crl_nextupdate", vec.utc(end),
            "-out", pem,
        )
        vec.openssl_text(ctx.openssl, ctx.env, private,
                         "crl", "-in", pem, "-outform", "DER", "-out", der)

        # Check the same DER the client will receive.
        checked = vec.openssl_text(
            ctx.openssl, ctx.env, private,
            "crl", "-inform", "DER", "-in", der, "-verify", "-CAfile", "ca.pem", "-text", "-noout",
        )
        vec.require("verify OK" in checked, f"{kind} CRL signature did not verify")
        vec.require(_signature_algorithms(checked) == ca_algs,
                    f"{kind} CRL signature algorithm does not match the issuer")
        last, nxt = _update_times(checked, "Last Update")
        vec.require((last, nxt) == (start, end), f"{kind} CRL update times are not exact")
        listed = sorted(s.upper() for s in re.findall(
            r"^[ \t]*Serial Number:[ \t]*([0-9A-Fa-f]+)[ \t]*$", checked, re.MULTILINE))
        vec.require(listed == sorted(serials), f"{kind} CRL revoked serials are not exact")


LEAF_KINDS = {"12": "P-256", "13": "ML-DSA-65"}
READY_WAIT = 5
SERVER_EXIT_WAIT = 3
CLIENT_WAIT = 20
MAX_TRACE = 4 << 20

HEADER = re.compile(r"^(>>>|<<<) (?:([^,\[]*), )?([A-Za-z?]+) \[length ([0-9a-fA-F]+)\]")
HEXLINE = re.compile(r"^\s+((?:[0-9a-fA-F]{2}\s*)+)$")


# ---------------------------------------------------------------- trace checks

def u(data, offset, width):
    return int.from_bytes(data[offset:offset + width], "big")


def take(data, offset, width):
    vec.require(offset + width <= len(data), "trace: truncated field")
    end = offset + width + u(data, offset, width)
    vec.require(end <= len(data), "trace: truncated vector")
    return bytes(data[offset + width:end]), end


def need_ext(exts, kind):
    vec.require(kind in exts, f"trace: missing extension {kind}")
    return exts[kind]


def parse_trace(trace):
    msgs, cur = [], None
    for line in trace.decode("ascii", "replace").splitlines():
        head = HEADER.match(line)
        if head:
            cur = [head.group(1), (head.group(2) or "").strip(), head.group(3), int(head.group(4), 16), bytearray()]
            msgs.append(cur)
            continue
        hexed = HEXLINE.match(line)
        if hexed and cur is not None:
            cur[4] += bytes.fromhex("".join(hexed.group(1).split()))
        else:
            cur = None
    return msgs


def parse_hello(body, server):
    vec.require(len(body) >= 35, "trace: short hello")
    _, o = take(body, 34, 1)
    if server:
        vec.require(o + 3 <= len(body) and body[o + 2] == 0, "trace: bad ServerHello")
        ciphers = [bytes(body[o:o + 2])]
        o += 3
    else:
        raw, o = take(body, o, 2)
        ciphers = [raw[i:i + 2] for i in range(0, len(raw), 2)]
        _, o = take(body, o, 1)
    exts = {}
    if o < len(body):
        raw, o = take(body, o, 2)
        i = 0
        while i < len(raw):
            kind = u(raw, i, 2)
            data, i = take(raw, i + 2, 2)
            vec.require(kind not in exts, "trace: duplicate extension")
            exts[kind] = data
    vec.require(o == len(body), "trace: trailing hello bytes")
    return bytes(body[:2]), ciphers, exts


def id_list(data, width=2):
    raw, end = take(data, 0, 2)
    vec.require(end == len(data) and len(raw) % width == 0, "trace: malformed ID list")
    return [u(raw, i, width) for i in range(0, len(raw), width)]


def key_share_groups(data):
    raw, end = take(data, 0, 2)
    vec.require(end == len(data), "trace: key share list length")
    groups, i = [], 0
    while i < len(raw):
        groups.append(u(raw, i, 2))
        _, i = take(raw, i + 2, 2)
    return groups


def is_grease_group(value):
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def alpn_names(data):
    raw, end = take(data, 0, 2)
    vec.require(end == len(data), "trace: ALPN list length")
    names, pos = [], 0
    while pos < len(raw):
        name, pos = take(raw, pos, 1)
        vec.require(name, "trace: empty ALPN name")
        names.append(name)
    return names


def verify_trace(trace, version, leaf, staple, accepted, *, ct_v2=False, ct_info=None, http_fetch=False):
    vec.require(version in ("12", "13"), "trace: bad version")
    label = "TLS 1.3" if version == "13" else "TLS 1.2"
    inb, outb, alerts = [], [], []
    for direction, ver, ctype, length, data in parse_trace(trace):
        vec.require(len(data) == length, "trace: message length mismatch")
        if ctype == "Handshake":
            vec.require(length >= 4 and u(data, 1, 3) == length - 4, "trace: bad handshake header")
            if data[0] not in (1, 2):
                vec.require(ver == label, "trace: handshake version label")
            (inb if direction == "<<<" else outb).append((data[0], bytes(data[4:])))
        elif ctype == "Alert":
            vec.require(length == 2, "trace: bad alert")
            alerts.append((direction, data[0]))
    in_types = [t for t, _ in inb]
    out_types = [t for t, _ in outb if t != 4]
    if version == "13":
        want_out = [2, 8, 11, 15, 20]
        want_in = [1, 20] if accepted else [1]
    else:
        want_out = [2, 11] + ([22] if staple else []) + [12, 14] + ([20] if accepted else [])
        want_in = [1, 16, 20] if accepted else [1]
    vec.require(out_types == want_out, f"trace: server handshake types {out_types[:12]}, expected {want_out}")
    vec.require(in_types == want_in, f"trace: client handshake types {in_types[:12]}, expected {want_in}")
    fin_len = 32 if version == "13" else 12
    vec.require(all(len(b) == fin_len for t, b in inb + outb if t == 20), "trace: bad Finished length")
    if accepted:
        vec.require(all(level != 2 for _, level in alerts), "trace: fatal alert in accepted run")
    else:
        levels = [level for d, level in alerts if d == "<<<"]
        vec.require(not levels or levels[0] == 2, "trace: client alert is not fatal")

    out = {}
    for kind, body in outb:
        out.setdefault(kind, body)
    cver, ciphers, cext = parse_hello(inb[0][1], False)
    sver, sciphers, sext = parse_hello(out[2], True)
    vec.require(cver == b"\x03\x03", "trace: ClientHello legacy version")
    vec.require(need_ext(cext, 0) == b"\x00\x0c\x00\x00\x09localhost", "trace: ClientHello SNI")
    vec.require(41 not in cext and 41 not in sext, "trace: PSK present")
    if http_fetch:
        vec.require(version == "13", "trace: daemon HTTP fetch requires TLS 1.3")
        names = alpn_names(need_ext(cext, 16))
        vec.require(len(names) in (1, 2) and names.count(b"http/1.1") == 1 and
                    all(name == b"http/1.1" or
                        (len(name) == 2 and is_grease_group(u(name, 0, 2))) for name in names),
                    "trace: HTTP fetch ALPN offer")
    else:
        vec.require(16 not in cext, "trace: ALPN present outside daemon HTTP fetch")
    vec.require(need_ext(cext, 5) == b"\x01\x00\x00\x00\x00", "trace: ClientHello status_request")
    vec.require(cext.get(52) == (b"" if ct_v2 else None), "trace: wrong transparency_info offer")
    vec.require(52 not in sext, "trace: unexpected ServerHello transparency_info")
    payload = b"\x01" + len(staple or b"").to_bytes(3, "big") + (staple or b"")
    if version == "13":
        vec.require(ciphers.count(b"\x13\x01") == 1 and sciphers == [b"\x13\x01"], "trace: cipher suite")
        versions = need_ext(cext, 43)
        offered, end = take(versions, 0, 1)
        vec.require(end == len(versions) and len(offered) % 2 == 0 and
                    any(u(offered, i, 2) == 0x0304 for i in range(0, len(offered), 2)),
                    "trace: ClientHello supported_versions")
        shares = key_share_groups(need_ext(cext, 51))
        groups = id_list(need_ext(cext, 10))
        if http_fetch:
            for label, offered in (("key_share", shares), ("groups", groups)):
                vec.require(len(offered) in (1, 2) and offered.count(0x11EC) == 1 and
                            all(group == 0x11EC or is_grease_group(group) for group in offered),
                            f"trace: HTTP fetch ClientHello {label}")
        else:
            vec.require(shares == [0x11EC], "trace: ClientHello key_share")
            vec.require(groups == [0x11EC], "trace: ClientHello groups")
        vec.require(5 not in sext, "trace: TLS 1.3 ServerHello status_request")
        vec.require(sver == b"\x03\x03" and need_ext(sext, 43) == b"\x03\x04", "trace: ServerHello version")
        ks = need_ext(sext, 51)
        vec.require(u(ks, 0, 2) == 0x11EC and len(ks) > 2, "trace: ServerHello key_share")
        body = out[11]
        vec.require(body[:1] == b"\x00", "trace: certificate context")
        lst, end = take(body, 1, 3)
        vec.require(end == len(body), "trace: certificate list")
        cert, o = take(lst, 0, 3)
        exts, o2 = take(lst, o, 2)
        vec.require(o2 == len(lst) and cert == leaf, "trace: delivered leaf mismatch")
        expected = {5: payload} if staple is not None else {}
        if ct_info is not None:
            expected[52] = ct_info
        actual = {}
        pos = 0
        while pos < len(exts):
            kind = u(exts, pos, 2)
            data, pos = take(exts, pos + 2, 2)
            vec.require(kind not in actual, "trace: repeated certificate extension")
            actual[kind] = data
        vec.require(actual == expected, "trace: delivered certificate extensions differ from fixture")
        vec.require(out[15][:2] == b"\x09\x05", "trace: CertificateVerify algorithm")
    else:
        vec.require(ciphers.count(b"\xc0\x2b") == 1 and sciphers == [b"\xc0\x2b"], "trace: cipher suite")
        vec.require(sver == b"\x03\x03" and 43 not in sext, "trace: ServerHello version")
        need_ext(cext, 23)
        need_ext(sext, 23)
        vec.require(sext.get(5) == (b"" if staple is not None else None),
                    "trace: TLS 1.2 status acknowledgement")
        vec.require(0x0017 in id_list(need_ext(cext, 10)), "trace: ClientHello groups")
        lst, end = take(out[11], 0, 3)
        cert, o = take(lst, 0, 3)
        vec.require(end == len(out[11]) and o == len(lst) and cert == leaf, "trace: delivered leaf mismatch")
        if staple is not None:
            vec.require(out[22] == payload, "trace: delivered status mismatch")
        ske = out[12]
        vec.require(len(ske) > 6 and ske[0] == 3 and ske[1:3] == b"\x00\x17", "trace: ServerKeyExchange curve")
        vec.require(ske[4 + ske[3]:6 + ske[3]] == b"\x04\x03", "trace: ServerKeyExchange algorithm")


def verify_result(code, output, version, issuer_id, label, cases=CASES, *, http_fetch=False):
    vec.require(version in ("12", "13"), "bad version")
    errors = {name: err for name, _, err, _ in cases}
    vec.require(label in errors, "unknown case label")
    err = errors[label]
    if err is None:
        expected = "HTTP OK 200\n" if http_fetch else f"OK {version} {issuer_id}\n"
        want = (0, expected)
    else:
        want = (2, f"REFUSED {err}\n")
    detail = output.decode("ascii").strip() if re.fullmatch(rb"(?:ERROR|REFUSED) [A-Za-z0-9_]+\n", output) else "unmatched output"
    vec.require((code, output) == (want[0], want[1].encode()), f"{label}: unexpected client result (exit {code}, {detail})")


# ---------------------------------------------------------------- process control

def kill(proc):
    try:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    if proc.stdin:
        try:
            proc.stdin.close()
        except OSError:
            pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_client(cmd, cwd, env):
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=CLIENT_WAIT)
    except subprocess.TimeoutExpired:
        raise vec.HarnessFailure("client timed out") from None
    finally:
        kill(proc)
    vec.require(len(out) <= vec.MAX_PROCESS_OUTPUT, "client produced oversized output")
    return proc.returncode, out


def run_case(ctx, private, case, now, version, issuer_id, label, resp, err, delta,
             *, ct_args=None, ct_info=None, ct_http=False):
    accepted = err is None
    leaf = (case / "leaf.der").read_bytes()
    staple = (case / resp).read_bytes() if resp else None
    port = free_port()
    trace, log = private / f"{label}.trace", private / f"{label}.out"
    cmd = [ctx.openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-naccept", "1", "-www", "-no_ticket",
           "-msg", "-msgfile", str(trace), "-cert", str(private / "leaf.pem"), "-key", str(private / "leaf.key")]
    if version == "13":
        cmd += ["-tls1_3", "-groups", "X25519MLKEM768", "-num_tickets", "0", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]
    else:
        cmd += ["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-groups", "P-256"]
    if resp:
        cmd += ["-status_file", str(case / resp)]
    if ct_info is not None:
        cmd += ["-serverinfo", str(private / "serverinfo.pem")]
    with open(log, "wb") as logf:
        server = subprocess.Popen(cmd, cwd=private, env=ctx.env, stdin=subprocess.PIPE, stdout=logf,
                                  stderr=subprocess.STDOUT, start_new_session=True)
    try:
        deadline = time.monotonic() + READY_WAIT
        while b"ACCEPT" not in log.read_bytes():
            vec.require(server.poll() is None, "server exited before ready")
            vec.require(time.monotonic() < deadline, "server not ready in time")
            time.sleep(0.02)
        client = [*ctx.runner, str(ctx.client), version, str(port), str(case / "ca.der"), str(case / "leaf.der"),
                  str(case / resp) if resp else "-", str(now + delta), str(issuer_id)]
        if ctx.cases is CRL_CASES:
            crl, policy = CRL_INPUTS[label]
            client += [str(case / crl) if crl else "-", policy]
        if ct_args is not None:
            client += ["--ct-v2-http" if ct_http else "--ct-v2", *ct_args]
        code, output = run_client(client, private, ctx.env)
        server.stdin.close()
        try:
            server_code = server.wait(timeout=SERVER_EXIT_WAIT)
            vec.require(server_code == 0 or (not accepted and server_code == 1), "unexpected server exit")
        except subprocess.TimeoutExpired:
            raise vec.HarnessFailure("server did not exit after client") from None
    finally:
        kill(server)
    verify_result(code, output, version, issuer_id, label, ctx.cases, http_fetch=ct_http)
    vec.require(trace.is_file() and trace.stat().st_size <= MAX_TRACE, "server trace missing or oversized")
    # Some s_server versions filter a response for a different CertID before
    # sending it. Select that expectation explicitly, never on a trace failure.
    expected_staple = None if ctx.expect_serial_filter and label == "other-serial" else staple
    verify_trace(trace.read_bytes(), version, leaf, expected_staple, accepted,
                 ct_v2=ct_args is not None, ct_info=ct_info, http_fetch=ct_http)
    return accepted


def run_pair(ctx, folder, algorithm, issuer_id, version):
    counts = [0, 0]

    def live(private, case, now):
        if ctx.cases is DELEGATED_CASES:
            mint_delegates(ctx, private, case, now)
        elif ctx.cases is CRL_CASES:
            mint_crls(ctx, private, case, now)
        for label, resp, err, delta in ctx.cases:
            try:
                accepted = run_case(ctx, private, case, now, version, issuer_id, label, resp, err, delta)
            except vec.HarnessFailure as exc:
                raise vec.HarnessFailure(f"{folder} TLS{version} {label}: {exc}") from None
            counts[0 if accepted else 1] += 1

    vec.mint_issuer(ctx.openssl, ctx.env, ctx.work, f"{folder}-v{version}", algorithm,
                    leaf_kind=LEAF_KINDS[version], live_check=live)
    expected = [7, 4] if ctx.cases is CRL_CASES else [2, 4] if ctx.cases is DELEGATED_CASES else [2, 6]
    vec.require(counts == expected, f"{folder} TLS{version}: unexpected tally {counts}")
    return counts


# ---------------------------------------------------------------- orchestration

def build_client(zig, mode, qemu, work, env):
    target = ["-target", "aarch64-linux-musl"] if qemu else []
    cmd = [zig, "build-exe"]
    for deps, module in (
        (["--dep", "onyx_server", "--dep", "cli"], "-Mroot=tools/armor_tls_status_client.zig"),
        (["--dep", "onyx_server"], "-Mcli=src/cli/root.zig"),
        ([], "-Monyx_server=src/root.zig"),
    ):
        cmd += [*target, f"-O{mode}", *deps, module]
    cmd.append(f"-femit-bin={work}/client")
    vec.run(cmd, cwd=vec.ROOT, env=env, timeout=900)
    return work / "client"


def execute(args, work):
    env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath), "HOME": os.environ.get("HOME", str(work))}
    env["OPENSSL_CONF"] = os.devnull
    for key in ("LD_LIBRARY_PATH", "OPENSSL_MODULES", "OPENSSL_ENGINES"):
        if key in os.environ:
            env[key] = os.environ[key]
    openssl = vec.resolve_executable(args.openssl, "openssl")
    zig = vec.resolve_executable(args.zig, "zig")
    qemu = vec.resolve_executable(args.qemu, "qemu") if args.qemu else None
    version_line = vec.openssl_text(openssl, env, vec.ROOT, "version").strip()
    vec.require(vec.OPENSSL_VERSION.match(version_line) is not None, "unsupported OpenSSL version")
    client = build_client(zig, args.optimize, qemu, work, env)
    ctx = types.SimpleNamespace(openssl=openssl, env=env, work=work, client=client, runner=[qemu] if qemu else [],
                                expect_serial_filter=args.expect_serial_filter,
                                cases=CRL_CASES if args.crl_only else DELEGATED_CASES if args.delegated_only else CASES)
    lines = [version_line.split(" (")[0][:60]]
    accepted = refused = 0
    for folder, algorithm, issuer_id in vec.ISSUERS:
        for version in ("12", "13"):
            ok, no = run_pair(ctx, folder, algorithm, issuer_id, version)
            accepted += ok
            refused += no
            lines.append(f"ok {folder} TLS{version}: {ok} accepted, {no} refused")
    expected = (56, 32) if args.crl_only else (16, 32) if args.delegated_only else (16, 48)
    vec.require((accepted, refused) == expected, "unexpected overall tally")
    if args.crl_only:
        lines.append("CRL: strict and optional caller lists with an OpenSSL-verified good staple sent in every case")
    elif args.delegated_only:
        lines.append("delegated: P-256 responder under each issuer, exact in-band staple for every case")
    elif args.expect_serial_filter:
        lines.append("8 server-filtered wrong-serial responses: verified Must-Staple absence only")
    else:
        lines.append("8 wrong-serial responses: delivered and refused by Armor")
    lines.append(f"PASS {accepted + refused} cases: {accepted} accepted, {refused} refused")
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--optimize", choices=("Debug", "ReleaseSafe", "ReleaseFast"), default="Debug")
    parser.add_argument("--qemu", default=None)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--crl-only", action="store_true",
                      help="check caller CRL policy alongside a matching Must-Staple response")
    mode.add_argument("--delegated-only", action="store_true",
                      help="exercise only delegated P-256 OCSP responders under all four issuers")
    mode.add_argument("--expect-serial-filter", action="store_true",
                        help="require s_server to omit all 8 wrong-serial staples (OpenSSL 4.1.1)")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    work, lines, code = None, [], 1
    try:
        os.umask(0o077)
        vec.SCRATCH.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="tls-status-", dir=vec.SCRATCH))
        work.chmod(0o700)
        lines = execute(args, work)
        code = 0
    except vec.HarnessFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: unexpected {type(exc).__name__}", file=sys.stderr)
    finally:
        if work is not None:
            shutil.rmtree(work)
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
