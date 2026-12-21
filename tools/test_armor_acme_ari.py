# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline tests for armor_acme_ari: mocked subprocess and HTTPS, synthetic data only."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_acme_ari as ari  # noqa: E402

HOST, PORT = ari.API_HOST, 14000
AKI = "69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4"
CERTID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"  # RFC 9773 example
URL = f"https://{HOST}:{PORT}/ari/renewalInfo/"
WIN = {"start": "2027-01-01T00:00:00Z", "end": "2027-01-02T00:00:00Z"}


def openssl_out(aki=AKI, serial="87654321"):
    return (f"serial={serial}\nX509v3 Authority Key Identifier:\n    {aki}\n"
            "notBefore=2026-12-21 02:10:30Z\nnotAfter=2027-03-21 02:10:29Z\n")


class Resp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status, self.body, self.headers = status, body, headers or {}

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def getheader(self, name, default=None):
        return self.headers.get(name, default)


def directory(url=URL, status=200):
    return Resp(status, json.dumps({"renewalInfo": url}).encode())


def info(window=WIN, retry="21600", status=200, ctype="application/json", body=None, **extra):
    raw = body if body is not None else json.dumps({"suggestedWindow": window, **extra}).encode()
    headers = {"Content-Type": ctype}
    if retry is not None:
        headers["Retry-After"] = retry
    return Resp(status, raw, headers)


class AriTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ca, self.leaf = Path(tmp.name, "ca.pem"), Path(tmp.name, "leaf.pem")
        for p in (self.ca, self.leaf):
            p.write_text("synthetic\n")

    def call(self, stdout=None, responses=None, run=None, host=HOST, port=PORT):
        out = (stdout or openssl_out()).encode()
        run = run or mock.Mock(return_value=subprocess.CompletedProcess([], 0, out, b""))
        with mock.patch.object(ari.subprocess, "run", run), \
                mock.patch.object(ari.ssl, "create_default_context") as ctx, \
                mock.patch.object(ari.http.client, "HTTPSConnection") as cls:
            cls.return_value.getresponse.side_effect = responses or [directory(), info()]
            self.run_mock, self.ctx, self.cls = run, ctx, cls
            return ari.evaluate("openssl", host, port, self.ca, self.leaf)

    def fails(self, **kw):
        with self.assertRaises(ari.AriError) as cm:
            self.call(**kw)
        self.assertNotIn(CERTID, str(cm.exception))

    def test_rfc9773_example_and_requests(self):
        self.assertEqual(self.call(), CERTID)
        conn = self.cls.return_value
        self.assertEqual([c.args[:2] for c in conn.request.call_args_list],
                         [("GET", "/dir"), ("GET", f"/ari/renewalInfo/{CERTID}")])
        self.assertEqual(self.cls.call_args.args, (HOST, PORT))
        for request in conn.request.call_args_list:
            self.assertEqual(request.kwargs["headers"]["User-Agent"], "Armor-ACME-Interop/1")
        self.assertEqual(self.cls.call_count, 2)
        conn.set_tunnel.assert_not_called()
        self.assertEqual(self.ctx.call_args.kwargs, {"cafile": str(self.ca)})
        call = self.run_mock.call_args
        self.assertEqual(set(call.kwargs["env"]), {"PATH"})
        self.assertEqual(call.kwargs["timeout"], 10)
        self.assertIn("iso_8601", call.args[0])

    def test_aki_formats(self):
        for aki in (AKI, "keyid:" + AKI, AKI.lower()):
            with self.subTest(aki=aki[:8]):
                self.assertEqual(self.call(openssl_out(aki)), CERTID)
        self.fails(stdout=openssl_out().replace("X509v3 Authority Key Identifier:", ""))
        self.fails(stdout=openssl_out(":".join(["AA"] * 65)))

    def test_serial_encoding(self):
        for h, want in (("7F", b"\x7f"), ("80", b"\x00\x80"), ("ABC", b"\x0a\xbc"),
                        ("7F" + "00" * 20, b"\x7f" + bytes(20))):
            self.assertEqual(ari._serial_octets(h), want)
        self.assertEqual(ari._b64(ari._serial_octets("7F")), "fw")
        self.assertEqual(ari._b64(ari._serial_octets("80")), "AIA")
        for h in ("00", "0", "0087", "0000AB", "FF" + "00" * 20, "01" + "00" * 21):
            with self.subTest(h=h), self.assertRaises(ari.AriError):
                ari._serial_octets(h)
        for serial in ("-87654321", "00", "0087654321", ""):
            self.fails(stdout=openssl_out(serial=serial))

    def test_subprocess_failures(self):
        big = subprocess.CompletedProcess([], 0, b"x" * (ari.MAX_OUT + 1), b"")
        bad = subprocess.CompletedProcess([], 1, openssl_out().encode(), b"")
        for run in (mock.Mock(side_effect=subprocess.TimeoutExpired("openssl", 10)),
                    mock.Mock(return_value=big), mock.Mock(return_value=bad),
                    mock.Mock(side_effect=FileNotFoundError())):
            self.fails(run=run)

    def test_preconditions(self):
        for host, port in (("127.0.0.1", PORT), ("localhost", PORT), (HOST, 0),
                           (HOST, 65536), (HOST, True)):
            self.fails(host=host, port=port)
        self.leaf.write_bytes(b"x" * (ari.MAX_FILE + 1))
        self.fails()
        self.leaf.unlink()
        self.fails()
        self.leaf.mkdir()
        self.fails()

    def test_directory_url_pinning(self):
        h = f"{HOST}:{PORT}"
        for bad in (f"http://{h}/ari/", f"https://127.0.0.2:{PORT}/ari/",
                    f"https://{HOST}:{PORT + 1}/ari/", f"https://{HOST}/ari/",
                    f"https://u:p@{h}/ari/", f"https://{h}/ari?x=1", f"https://{h}/ari#f",
                    f"https://{h}/a/../b", f"https://{h}/a//b", f"https://{h}", None, 7):
            with self.subTest(url=bad):
                self.fails(responses=[directory(bad)])
                self.assertEqual(self.cls.return_value.request.call_count, 1)

    def test_explanation_url_is_never_fetched(self):
        self.call(responses=[directory(), info(explanationURL="https://example.invalid/why")])
        self.assertEqual(self.cls.return_value.request.call_count, 2)
        self.fails(responses=[directory(), info(explanationURL=5)])

    def test_window(self):
        shifted = {"start": "2027-01-01T01:00:00.123456789+01:00", "end": WIN["end"]}
        self.assertEqual(self.call(responses=[directory(), info(window=shifted)]), CERTID)
        for w in ({"start": WIN["end"], "end": WIN["start"]},
                  {"start": WIN["start"], "end": WIN["start"]},
                  {"start": "2026-12-01T00:00:00Z", "end": WIN["end"]},
                  {"start": WIN["start"], "end": "2027-04-01T00:00:00Z"},
                  {"start": "2027-01-01T00:00:00", "end": WIN["end"]},
                  {"start": 5, "end": WIN["end"]}, {"start": WIN["start"]}, None, "x"):
            with self.subTest(window=w):
                self.fails(responses=[directory(), info(window=w)])

    def test_body_rejects(self):
        for body in (b"{", b"[]", b"\xff", b"x" * (ari.MAX_BODY + 1)):
            self.fails(responses=[directory(), info(body=body)])
        self.fails(responses=[Resp(200, b"x" * (ari.MAX_BODY + 1))])
        self.fails(responses=[directory(), info(ctype="text/html")])

    def test_retry_after_rejects(self):
        for value in (None, "0", "abc", "-1", "+21600", "21600.0", "21601", "604801", "\u0662\u0661"):
            with self.subTest(value=value):
                self.fails(responses=[directory(), info(retry=value)])

    def test_bad_status_and_transport(self):
        for status in (201, 301, 302, 307, 404, 500):
            self.fails(responses=[directory(status=status)])
            self.fails(responses=[directory(), info(status=status)])
        self.fails(responses=[OSError("boom " + CERTID)])
        self.fails(responses=[directory(), ari.http.client.HTTPException(CERTID)])

    def test_no_output(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.call()
            self.fails(responses=[directory(), info(status=500)])
        self.assertEqual(out.getvalue() + err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
