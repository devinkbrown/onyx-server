# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for armor_tls_status_interop.verify_trace and verify_result.

No sockets, no credentials: all handshake frames are synthetic. Run with:
    python3 -B tools/test_armor_tls_status_interop.py -v
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import armor_quic_status_interop as vec  # noqa: E402
import armor_tls_status_interop as tls  # noqa: E402

LEAF = b"\x30\x03leaf-der-synthetic"
STAPLE = b"\x30\x03ocsp-response-synthetic"
VERSIONS = ("12", "13")
NAMES = {1: "ClientHello", 2: "ServerHello", 8: "EncryptedExtensions",
         11: "Certificate", 12: "ServerKeyExchange", 14: "ServerHelloDone",
         15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished",
         22: "CertificateStatus"}


# ---- synthetic wire encoders (same layout as vec.vector / vec.extension_body) ----
def vector(width, data):
    return len(data).to_bytes(width, "big") + data


def ext(ext_type, body):
    return ext_type.to_bytes(2, "big") + vector(2, body)


def hs(msg_type, body):
    return bytes([msg_type]) + vector(3, body)


def status_ext(staple):
    return ext(5, b"\x01" + vector(3, staple))


def client_hello(version, http_fetch=False, ct_v2=False):
    if version == "13":
        groups = b"\x11\xec"
        shares = b"\x11\xec" + vector(2, b"k" * 1216)
        fetch_ext = b""
        if http_fetch:
            grease = b"\x1a\x1a"
            groups = grease + groups
            shares = grease + vector(2, b"\x00") + shares
            fetch_ext = ext(16, vector(2, vector(1, grease) + vector(1, b"http/1.1")))
        exts = (ext(43, b"\x02\x03\x04") + ext(10, vector(2, groups))
                + ext(13, vector(2, b"\x09\x05"))
                + ext(51, vector(2, shares))
                + ext(5, b"\x01\x00\x00\x00\x00") + fetch_ext
                + (ext(52, b"") if ct_v2 else b""))
        suites = b"\x13\x01"
    else:
        exts = (ext(23, b"") + ext(5, b"\x01\x00\x00\x00\x00")
                + ext(10, vector(2, b"\x00\x17")))
        suites = b"\xc0\x2b"
    exts = ext(0, vector(2, b"\x00" + vector(2, b"localhost"))) + exts
    return hs(1, b"\x03\x03" + b"\x11" * 32 + b"\x00" + vector(2, suites)
              + b"\x01\x00" + vector(2, exts))


def server_hello(version, status_ack=False):
    if version == "13":
        exts = ext(43, b"\x03\x04") + ext(51, b"\x11\xec" + vector(2, b"s" * 1120))
        suite = b"\x13\x01"
    else:
        exts = ext(23, b"")
        suite = b"\xc0\x2b"
    if status_ack:
        exts += ext(5, b"")
    return hs(2, b"\x03\x03" + b"\x22" * 32 + b"\x00" + suite + b"\x00" + vector(2, exts))


def cert13(leaf, exts):
    return hs(11, b"\x00" + vector(3, vector(3, leaf) + vector(2, exts)))


def cert12(leaf):
    return hs(11, vector(3, vector(3, leaf)))


def status12(staple):
    return hs(22, b"\x01" + vector(3, staple))


def steps(version, leaf=LEAF, staple=STAPLE, accepted=True, http_fetch=False, ct_v2=False):
    """Return [(direction, kind, message)] for a server-side OpenSSL trace."""
    out, srv, cli = [], ">>>", "<<<"
    out.append((cli, "hs", client_hello(version, http_fetch=http_fetch, ct_v2=ct_v2)))
    out.append((srv, "hs", server_hello(version, version == "12" and staple is not None)))
    if version == "13":
        out.append((srv, "hs", hs(8, vector(2, b""))))
        out.append((srv, "hs", cert13(leaf, status_ext(staple) if staple else b"")))
        out.append((srv, "hs", hs(15, b"\x09\x05" + vector(2, b"sig"))))
        out.append((srv, "hs", hs(20, b"f" * 32)))
        out.append((cli, "hs", hs(20, b"c" * 32)) if accepted
                   else (cli, "alert", b"\x02\x2a"))
    else:
        out.append((srv, "hs", cert12(leaf)))
        if staple:
            out.append((srv, "hs", status12(staple)))
        out.append((srv, "hs", hs(12, b"\x03\x00\x17" + vector(1, b"p" * 65)
                                  + b"\x04\x03" + vector(2, b"sig"))))
        out.append((srv, "hs", hs(14, b"")))
        if accepted:
            out += [(cli, "hs", hs(16, vector(1, b"p" * 65))),
                    (cli, "ccs", b"\x01"),
                    (cli, "hs", hs(20, b"c" * 12)),
                    (srv, "ccs", b"\x01"),
                    (srv, "hs", hs(20, b"s" * 12))]
        else:
            out.append((cli, "alert", b"\x02\x2a"))
    return out


def hexlines(data):
    return "".join("    " + " ".join("%02x" % b for b in data[i:i + 16]) + " \n"
                   for i in range(0, len(data), 16))


def render(version, st):
    """Format steps like `openssl s_server -msg` output."""
    v = "1.3" if version == "13" else "1.2"
    parts = []
    for direction, kind, msg in st:
        if kind == "hs":
            head = "%s TLS %s, Handshake [length %04x], %s" % (
                direction, v, len(msg), NAMES.get(msg[0], "Unknown"))
        elif kind == "ccs":
            head = "%s TLS 1.2, ChangeCipherSpec [length %04x]" % (direction, len(msg))
        else:
            head = "%s TLS %s, Alert [length %04x], fatal bad_certificate" % (
                direction, v, len(msg))
        parts.append(head + "\n" + hexlines(msg))
    return "".join(parts).encode()


def index(st, msg_type, direction=">>>"):
    return next(i for i, s in enumerate(st)
                if s[1] == "hs" and s[2][0] == msg_type and s[0] == direction)


class TraceTests(unittest.TestCase):
    def ok(self, version, st, leaf=LEAF, staple=STAPLE, accepted=True, raw=None):
        tls.verify_trace(raw if raw is not None else render(version, st),
                         version, leaf, staple, accepted)

    def bad(self, version, st, leaf=LEAF, staple=STAPLE, accepted=True, raw=None):
        with self.assertRaises(vec.HarnessFailure):
            self.ok(version, st, leaf, staple, accepted, raw)

    def test_positive_accept_and_refuse(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                self.ok(v, steps(v))
                self.ok(v, steps(v, accepted=False), accepted=False)

    def test_positive_absent_refusal(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                self.ok(v, steps(v, staple=None, accepted=False),
                        staple=None, accepted=False)

    def test_http_fetch_alpn_grease_and_hybrid_offer(self):
        for accepted in (True, False):
            with self.subTest(accepted=accepted):
                trace = render("13", steps("13", accepted=accepted, http_fetch=True, ct_v2=True))
                tls.verify_trace(trace, "13", LEAF, STAPLE, accepted,
                                 ct_v2=True, http_fetch=True)
        with self.assertRaises(vec.HarnessFailure):
            tls.verify_trace(render("13", steps("13", http_fetch=True, ct_v2=True)),
                             "13", LEAF, STAPLE, True, ct_v2=True)

    def test_http_fetch_success_output_is_distinct_and_exact(self):
        tls.verify_result(0, b"HTTP OK 200\n", "13", 0x0807, "accepted",
                          (("accepted", "current.der", None, 10),), http_fetch=True)
        with self.assertRaises(vec.HarnessFailure):
            tls.verify_result(0, b"HTTP OK 200 issuer=0807\n", "13", 0x0807, "accepted",
                              (("accepted", "current.der", None, 10),), http_fetch=True)

    def test_tls12_refusal_without_alert(self):
        st = steps("12", accepted=False)[:-1]
        self.ok("12", st, accepted=False)

    def test_client_status_request(self):
        for version in VERSIONS:
            st = steps(version)
            hello = st[0][2].replace(ext(5, b"\x01\x00\x00\x00\x00"), ext(5, b"\x02\x00\x00\x00\x00"))
            st[0] = ("<<<", "hs", hello)
            self.bad(version, st)

    def test_status_acknowledgement(self):
        for version in VERSIONS:
            st = steps(version)
            st[1] = (">>>", "hs", server_hello(version, version == "13"))
            self.bad(version, st)
        st = steps("12", staple=None, accepted=False)
        st[1] = (">>>", "hs", server_hello("12", True))
        self.bad("12", st, staple=None, accepted=False)

    def test_missing_status_when_expected(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                self.bad(v, steps(v, staple=None, accepted=False), accepted=False)

    def test_status_when_none_expected(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                self.bad(v, steps(v, accepted=False), staple=None, accepted=False)

    def test_changed_status_or_leaf(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                other = STAPLE[:-1] + b"X"
                self.bad(v, steps(v, staple=other))
                self.bad(v, steps(v, leaf=LEAF[:-1] + b"X"))

    def test_invalid_direction(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                st = steps(v)
                i = index(st, 11)
                st[i] = ("<<<",) + st[i][1:]
                self.bad(v, st)
                st = steps(v)
                st[0] = (">>>",) + st[0][1:]
                self.bad(v, st)

    def test_wrong_version_label(self):
        for v, other in (("13", "12"), ("12", "13")):
            with self.subTest(version=v):
                self.bad(v, None, raw=render(other, steps(v)))

    def test_duplicate_status(self):
        st = steps("13")
        i = index(st, 11)
        st[i] = (">>>", "hs", cert13(LEAF, status_ext(STAPLE) + status_ext(STAPLE)))
        self.bad("13", st)
        st = steps("12")
        i = index(st, 22)
        st.insert(i, st[i])
        self.bad("12", st)

    def test_malformed_or_truncated(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                st = steps(v)
                raw = render(v, st)
                self.bad(v, None, raw=raw[:-20])  # last fragment cut short
                self.bad(v, None, raw=b"")
                self.bad(v, None, raw=b"\x00garbage\n")
                i = index(st, 11)
                short = list(st)
                short[i] = (">>>", "hs", st[i][2][:-1])  # handshake length mismatch
                self.bad(v, short)

    def test_accept_without_finished(self):
        for v in VERSIONS:
            with self.subTest(version=v):
                st = steps(v)
                j = max(k for k, s in enumerate(st)
                        if s[0] == "<<<" and s[1] == "hs" and s[2][0] == 20)
                del st[j]
                self.bad(v, st)
                # refusal-shaped trace claimed as accepted
                self.bad(v, steps(v, accepted=False))

    def test_refusal_with_finished(self):
        st = steps("13", accepted=False) + [("<<<", "hs", hs(20, b"c" * 32))]
        self.bad("13", st, accepted=False)
        st = steps("12", accepted=False) + [("<<<", "hs", hs(16, vector(1, b"p" * 65))),
                                            ("<<<", "hs", hs(20, b"c" * 12))]
        self.bad("12", st, accepted=False)
        st = steps("12", accepted=False)
        st.append(("<<<", "hs", hs(16, vector(1, b"p" * 65))))
        self.bad("12", st, accepted=False)


class ResultTests(unittest.TestCase):
    LABELS = ("good", "by-key", "revoked", "unknown", "no-next", "other-serial",
              "late", "absent")

    def ok(self, *args):
        tls.verify_result(*args)

    def bad(self, *args):
        with self.assertRaises(vec.HarnessFailure):
            tls.verify_result(*args)

    def test_positive_pass_cases(self):
        for v in VERSIONS:
            for label in ("good", "by-key"):
                self.ok(0, ("OK %s 3\n" % v).encode(), v, 3, label)

    def test_positive_refusals(self):
        for v in VERSIONS:
            for label in self.LABELS[2:]:
                name = "CertificateRevoked" if label == "revoked" else "BadCertificate"
                with self.subTest(version=v, label=label):
                    self.ok(2, ("REFUSED %s\n" % name).encode(), v, 1, label)

    def test_unexpected_acceptance(self):
        for label in self.LABELS[2:]:
            with self.subTest(label=label):
                self.bad(0, b"OK 13 2\n", "13", 2, label)

    def test_unexpected_refusal_of_pass_case(self):
        for label in ("good", "by-key"):
            self.bad(2, b"REFUSED BadCertificate\n", "12", 2, label)

    def test_wrong_error_name(self):
        self.bad(2, b"REFUSED BadCertificate\n", "13", 2, "revoked")
        for label in ("unknown", "no-next", "other-serial", "late", "absent"):
            self.bad(2, b"REFUSED CertificateRevoked\n", "13", 2, label)
        self.bad(2, b"REFUSED DecodeError\n", "13", 2, "unknown")

    def test_nonzero_error_codes(self):
        self.bad(1, b"", "13", 2, "good")
        self.bad(1, b"OK 13 2\n", "13", 2, "good")
        self.bad(1, b"REFUSED BadCertificate\n", "13", 2, "unknown")
        self.bad(3, b"REFUSED BadCertificate\n", "13", 2, "unknown")
        self.bad(-9, b"", "12", 2, "revoked")

    def test_exact_output_required(self):
        self.bad(0, b"OK 13 2", "13", 2, "good")
        self.bad(0, b"OK 13 2\nextra\n", "13", 2, "good")
        self.bad(0, b"warning\nOK 13 2\n", "13", 2, "good")
        self.bad(0, b"ok 13 2\n", "13", 2, "good")
        self.bad(0, b"OK 13 2\r\n", "13", 2, "good")
        self.bad(0, b"", "13", 2, "good")
        self.bad(2, b"REFUSED BadCertificate", "13", 2, "unknown")
        self.bad(2, b"REFUSED BadCertificate\nmore\n", "13", 2, "unknown")
        self.bad(2, b"OK 13 2\n", "13", 2, "unknown")

    def test_delegated_identity_and_error_matrix(self):
        expected = {
            "d-byname": None, "d-bykey": None, "d-revoked": "CertificateRevoked",
            "d-no-eku": "BadCertificate", "d-omitted": "BadCertificate",
            "d-dlg-expired": "BadCertificate",
        }
        self.assertEqual({name: err for name, _, err, _ in tls.DELEGATED_CASES}, expected)
        self.assertEqual(set(expected), set(tls._DELEGATE_PLAN))
        for v in VERSIONS:
            for label, err in expected.items():
                with self.subTest(version=v, label=label):
                    ok = f"OK {v} 2\n".encode()
                    refused = f"REFUSED {err or 'BadCertificate'}\n".encode()
                    self.ok(2 if err else 0, refused if err else ok, v, 2, label, tls.DELEGATED_CASES)
                    self.bad(0 if err else 2, ok if err else refused, v, 2, label, tls.DELEGATED_CASES)
                    self.bad(0, ok, v, 2, label)
        self.bad(2, b"REFUSED BadCertificate\n", "13", 2, "d-revoked", tls.DELEGATED_CASES)

    def test_crl_delegated_and_direct_are_distinct(self):
        self.assertEqual(len(tls.CRL_CASES), 11)
        self.assertEqual({row[0] for row in tls.CRL_CASES}, set(tls.CRL_INPUTS))
        self.assertTrue(all(row[1] == "good.der" for row in tls.CRL_CASES))
        self.assertEqual(tls.CRL_INPUTS["c-absent"], (None, "strict"))
        self.assertEqual(tls.CRL_INPUTS["c-leaf"], ("leaf.crl.der", "strict"))
        self.assertEqual(tls.CRL_INPUTS["c-leaf-opt"], ("leaf.crl.der", "optional"))
        for label, _, _, _ in tls.CRL_CASES:
            self.bad(0, b"OK 13 2\n", "13", 2, label, tls.DELEGATED_CASES)
            self.bad(0, b"OK 13 2\n", "13", 2, label)
        for label in ("c-leaf", "c-leaf-opt"):
            self.ok(2, b"REFUSED CertificateRevoked\n", "13", 2, label, tls.CRL_CASES)
            self.bad(2, b"REFUSED BadCertificate\n", "13", 2, label, tls.CRL_CASES)

    def test_delegated_responder_id_form(self):
        by_name = "   Responder Id: CN = Armor OCSP delegate good\n"
        by_key = "   Responder Id: " + "ab" * 20 + "\n"
        tls._check_responder_id(by_key, "good", True)
        tls._check_responder_id(by_name, "good", False)
        for text, key in ((by_key, False), (by_name, True), (by_name * 2, False),
                          (by_key[:-3], True), (by_name.replace("good", "short"), False)):
            with self.assertRaises(vec.HarnessFailure):
                tls._check_responder_id(text, "good", key)

    def test_crl_update_boundaries(self):
        timings = {label: (err, delta) for label, _, err, delta in tls.CRL_CASES}
        self.assertEqual(timings["c-future"], ("BadCertificate", tls._CRL_T - 1))
        self.assertEqual(timings["c-this"], (None, tls._CRL_T))
        self.assertEqual(timings["c-next-1"], (None, tls._CRL_N - 1))
        self.assertEqual(timings["c-stale"], ("BadCertificate", tls._CRL_N))
        self.assertEqual(timings["c-opt-future"], (None, tls._CRL_T - 1))
        self.assertEqual(timings["c-opt-stale"], (None, tls._CRL_N))
        for prefix in ("This Update", "Last Update"):
            text = f"   {prefix}: Jan  1 00:10:00 2026 GMT\n    Next Update: Jan  1 00:25:00 2026 GMT\n"
            first, last = tls._update_times(text, prefix)
            self.assertEqual(last - first, 900)
            for broken in (text.splitlines()[0], text + text, text.replace("2026", "invalid")):
                with self.assertRaises(vec.HarnessFailure):
                    tls._update_times(broken, prefix)

    def test_wrong_version_or_issuer(self):
        self.bad(0, b"OK 12 2\n", "13", 2, "good")
        self.bad(0, b"OK 13 3\n", "13", 2, "good")


if __name__ == "__main__":
    unittest.main()
