#!/usr/bin/env python3
"""Synthetic parser, cleanup, drift, and redaction tests for armor_peer_suite."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import armor_peer_suite as suite


def openssl_output() -> bytes:
    return b"OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)\n"


def ech_output() -> bytes:
    lines = [b"OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)"]
    for scheme in ("ed25519", "mldsa65"):
        for hpke in ("AES-128-GCM", "ChaCha20-Poly1305"):
            for mode in ("direct", "HRR"):
                lines.append(f"PASS Armor client ECH {scheme}, {hpke}, {mode}".encode())
    lines.extend((
        b"PASS OpenSSL client ECH, pinned localhost, hybrid irc echo (hybrid-direct)",
        b"PASS OpenSSL client ECH, pinned localhost, hybrid irc echo (hybrid-HRR-capable)",
        b"PASS stale ECH config rejected with handshake/ech and TLS alert 121",
    ))
    for label in ("old", "new"):
        for mode in ("direct", "HRR"):
            lines.append(f"PASS OpenSSL ECH overlap accepts {label} config, {mode}".encode())
    lines.extend((
        b"PASS unknown overlap config receives exactly the new retry list",
        b"PASS valid-cover control with PRIVATE_NAME: stale retry and explicit replacement accepted",
        b"PASS wrong-cover stale config: identity failure with retry extension sent, no session or reconnect",
        b"PASS old config against new-only private default: ECH refused without retry material or verified session",
        b"ECH rotation counts: accepted HRR handshakes=2; new-connection retry responses=5; explicit fresh retry-config connections=1",
    ))
    return b"\n".join(lines) + b"\n"


def peer_output() -> bytes:
    lines = [
        "PASS loss openssl/direct: dropped_datagram=1200B dropped_handshake=700B coalesced_initial=1 later_handshake=1 same_scid=1 retry_wire=0 token_initial=0 server_initial_only=0 post_drop_initial=0 post_drop_token_initial=0 repeated_initial=0",
        "PASS loss openssl/retry: dropped_datagram=1200B dropped_handshake=700B coalesced_initial=1 later_handshake=1 same_scid=1 retry_wire=1 token_initial=1 server_initial_only=0 post_drop_initial=0 post_drop_token_initial=0 repeated_initial=0",
        "PASS loss curl/direct: dropped_datagram=1200B dropped_handshake=700B coalesced_initial=1 later_handshake=1 same_scid=1 retry_wire=0 token_initial=0 server_initial_only=0 post_drop_initial=0 post_drop_token_initial=0 repeated_initial=0",
        "PASS loss curl/retry: dropped_datagram=1200B dropped_handshake=700B coalesced_initial=1 later_handshake=1 same_scid=1 retry_wire=1 token_initial=1 server_initial_only=0 post_drop_initial=0 post_drop_token_initial=0 repeated_initial=0",
        "PASS Armor QUIC PQ peers: 8 strict verification cases (OpenSSL 3.5.9, 4 baseline + 4 loss; OpenSSL and curl; direct and Retry)",
    ]
    return ("\n".join(lines) + "\n").encode()


def ech_dot_output() -> bytes:
    return ("\n".join(suite.DOT_CASES) + "\n").encode("ascii")


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    status = Path(f"/proc/{pid}/stat")
    if status.is_file():
        try:
            if status.read_text().split()[2] == "Z":
                return False
        except (OSError, IndexError):
            pass
    return True


def wait_gone(pid: int) -> bool:
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if not process_alive(pid):
            return True
        time.sleep(0.01)
    return not process_alive(pid)


class ArmorPeerSuiteTests(unittest.TestCase):
    def test_driver_allowlist_cannot_substitute_for_tracked_sources(self) -> None:
        for inventory, expected in ((b"", "source_tree_empty"), (b"src/root.zig\0", "source_input_missing")):
            with self.subTest(expected=expected), mock.patch.object(
                suite.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, inventory)
            ), self.assertRaises(suite.SuiteFailure) as raised:
                suite.public_input_paths(Path("copy"))
            self.assertEqual(expected, raised.exception.code)

    def test_ct_drivers_are_fixed_and_recorded(self) -> None:
        specs = suite.driver_specs(python_executable=Path("python3"), armor=Path("armor"),
                                   zig=Path("zig"), openssl35=Path("openssl35"),
                                   openssl4=Path("openssl4"), curl=Path("curl"),
                                   driver_root=Path("copy"))
        self.assertEqual([(s.row_id, s.expected) for s in specs],
                         [(row["id"], row["expected"]) for row in suite.expected_rows()])
        self.assertEqual(len({s.row_id for s in specs}), 13)
        self.assertIn("tools/armor_ech_dot_ct_interop.py", suite.TOOL_INPUTS)
        self.assertEqual(specs[12].validator, "ech_dot_ct")
        self.assertEqual(specs[12].command, ("python3", "-B", str(Path("copy/tools/armor_ech_dot_ct_interop.py")),
                                             "--armor", "armor", "--openssl", "openssl4"))
        self.assertEqual(specs[10].validator, "ct_rotation")
        self.assertEqual(specs[10].command, ("python3", "-B", str(Path("copy/tools/armor_ct_list_rotation.py")),
                                             "--armor", "armor", "--openssl", "openssl4", "--zig", "zig"))
        self.assertEqual(specs[11].row_id, "tls.ech.dot.openssl4")
        self.assertEqual(specs[11].validator, "ech_dot")
        self.assertEqual(specs[11].expected, {"pass_lines": 6, "confirmed_successes": 5,
                                               "confirmed_refusal_summaries": 1})
        self.assertEqual(specs[11].command, ("python3", "-B", str(Path("copy/tools/armor_ech_dot_interop.py")),
                                             "--armor", "armor", "--openssl", "openssl4"))
        for spec, peer, mode in zip(specs[8:10], ("openssl35", "openssl4"), ("direct", "http_fetch")):
            self.assertIn(spec.validator, suite.VALIDATORS)
            self.assertEqual(spec.expected, {"mode": mode, "cases": 11, "accepted": 5, "refused": 6})
            self.assertEqual(spec.command, ("python3", "-B", str(Path("copy/tools/armor_ct_v2_tls.py")),
                                           "--optimize", "ReleaseSafe", "--openssl", peer, "--zig", "zig")
                             + (("--http-fetch",) if mode == "http_fetch" else ()))
        self.assertTrue({"tools/armor_ct_list_rotation.py", "tools/armor_ct_list_fetch.zig",
                         "tools/armor_ct_log_list.py", "tools/armor_ct_v2_tls.py", "tools/armor_ct_v2_carriers.py",
                         "tools/armor_ct_v2_interop.py", "tools/armor_quic_status_interop.py",
                         "tools/armor_tls_status_interop.py", "tools/armor_tls_status_client.zig"}
                        .issubset(suite.TOOL_INPUTS))
        self.assertTrue({"tools/armor_ech_dot_interop.py", "tools/armor_ech_interop.py",
                         "tools/armor_ech_provision_interop.py", "tools/armor_mldsa_client_interop.py",
                         "tools/armor_mldsa_sign_interop.py", "tools/armor_go_pq_interop.py",
                         "tools/armor_pq_interop.py"}.issubset(suite.TOOL_INPUTS))

    def test_compression_requires_path_results_and_identity_controls(self) -> None:
        banner = b"OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)\n"
        path = b"PASS 8 selected-path sessions with extra and duplicate certificates, two anchor orders and 1 trust refusal\n"
        matrix = (
            b"PASS 36 ML-DSA-leaf matrix sessions: 3 schemes x 3 suites x direct/HRR x offered/not offered\n"
            b"PASS 12 Ed25519-leaf matrix sessions: 3 suites x direct/HRR x offered/not offered; compression checked\n"
            b"PASS 1 offered-but-disabled fallback session; 4 expected rejects (wrong CA/name for ML-DSA and Ed25519)\n"
        )
        complete = banner + path + matrix
        observed = suite.validate_compression(complete, "OpenSSL 4.1.1")
        self.assertEqual(observed, suite.expected_rows()[7]["expected"])
        self.assertEqual(observed["expected_rejects"], 5)
        for bad in (banner + matrix, complete + path, banner + matrix + path, complete + b"extra\n",
                    complete.replace(b"1 trust refusal", b"0 trust refusals"),
                    complete.replace(b"4 expected rejects", b"3 expected rejects")):
            with self.subTest(bad=bad), self.assertRaises(suite.SuiteFailure):
                suite.validate_compression(bad, "OpenSSL 4.1.1")

    def test_signed_ct_is_required_through_ech_retry_and_expiry(self) -> None:
        summary = "PASS OpenSSL 4.1.1 1 Dec 2026 signed CT over authenticated DoT/ECH"
        cases = list(suite.DOT_CT_CASES)
        self.assertEqual(len(cases), 8)
        output = "\n".join(cases + [summary]).encode()
        self.assertEqual(suite.validate_ech_dot_ct(output, "OpenSSL 4.1.1"),
                         suite.expected_rows()[12]["expected"])
        for bad in (b"", output.split(b"\n", 1)[1], output + b"\nextra",
                    output.replace(b"4.1.1", b"4.1.10"),
                    output.replace(cases[2].encode(), cases[3].encode()),
                    output.replace(cases[-1].encode(), b"PASS delayed"),
                    "\n".join(cases[::-1] + [summary]).encode()):
            with self.subTest(bad=bad), self.assertRaises(suite.SuiteFailure):
                suite.validate_ech_dot_ct(bad, "OpenSSL 4.1.1")

    def test_signed_ct_checkpoint_decisions_and_handshakes_are_all_required(self) -> None:
        rows = []
        for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            rows.extend([f"PASS {alg} 9 offline checkpoint decisions",
                         f"PASS {alg} restart and HTTPS log=new, outcome=accepted",
                         f"PASS {alg} restart and HTTPS log=old, outcome=InsufficientScts",
                         f"PASS {alg} restart and HTTPS log=absent, outcome=InsufficientScts"])
        rows.append("PASS OpenSSL 4.1.1 4 Nov 2026 managed CT, 27 offline decisions and 9 HTTPS handshakes")
        output = "\n".join(rows).encode()
        self.assertEqual(suite.validate_ct_rotation(output, "OpenSSL 4.1.1"), suite.expected_rows()[10]["expected"])
        for bad in (b"", output.replace(b"4.1.1", b"3.5.9"), output.replace(b"-44", b"-65"), output + b"\nextra",
                    output.replace(b"InsufficientScts", b"accepted"), output.replace(rows[1].encode(), b"")):
            with self.assertRaises(suite.SuiteFailure):
                suite.validate_ct_rotation(bad, "OpenSSL 4.1.1")

    def test_ct_parser_requires_exact_results_version_and_client_mode(self) -> None:
        cases = "\n".join(suite.CT_CASES) + "\n"
        version = "OpenSSL 3.5.9"
        summary = "PASS OpenSSL 3.5.9 29 Sep 2026 TLS 1.3, group 4588, ML-DSA-65 proof, Ed25519 issuer"
        for validator, mode, suffix in ((suite.validate_ct_direct, "direct", ""),
                                         (suite.validate_ct_http_fetch, "http_fetch", ", http_fetch")):
            complete = cases + summary + suffix + "\n"
            self.assertEqual(validator(complete.encode(), version),
                             {"mode": mode, "cases": 11, "accepted": 5, "refused": 6})
            alternate = "" if suffix else ", http_fetch"
            for bad in (complete.replace("3.5.9", "3.5.90"), complete.split("\n", 1)[1],
                        complete.replace("outcome=BadSct", "outcome=accepted", 1),
                        complete.replace("quorum=3", "quorum=2", 1),
                        complete.replace(suite.CT_CASES[2], suite.CT_CASES[1]),
                        complete + "PASS extra\n", cases + summary + alternate):
                with self.subTest(mode=mode, bad=bad), self.assertRaises(suite.SuiteFailure):
                    validator(bad.encode(), version)

    def test_version_normalization_requires_expected_peer_features(self) -> None:
        armor = suite.normalize_version("armor", suite.ProcessResult(
            0, "armor — pure-Zig crypto toolkit (test)\nusage: armor".encode(), b""))
        self.assertTrue(armor.startswith("unreported-version"))
        self.assertEqual("OpenSSL 3.5.9", suite.normalize_version("openssl35", suite.ProcessResult(
            0, openssl_output(), b"")))
        curl = suite.normalize_version("curl", suite.ProcessResult(
            0,
            b"curl 8.24.0 (linux) OpenSSL/3.5.10\nFeatures: alt-svc HTTP3 IPv6\n",
            b"",
        ))
        self.assertEqual("curl 8.24.0; HTTP/3; OpenSSL 3.5.10", curl)
        with self.assertRaises(suite.SuiteFailure):
            suite.normalize_version("curl", suite.ProcessResult(0, b"curl 8.24.0\nFeatures: SSL\n", b""))

    def test_ech_parser_requires_distinct_pass_markers_and_exact_rotation_counts(self) -> None:
        observed = suite.validate_ech(ech_output(), "OpenSSL 4.1.1")
        self.assertEqual(19, observed["pass_lines"])
        self.assertEqual([2, 5, 1], observed["rotation_counts"])
        duplicate = ech_output().replace(
            b"PASS valid-cover control with PRIVATE_NAME: stale retry and explicit replacement accepted",
            b"PASS unknown overlap config receives exactly the new retry list",
        )
        with self.assertRaises(suite.SuiteFailure):
            suite.validate_ech(duplicate, "OpenSSL 4.1.1")
        wrong_rotation = ech_output().replace(b"handshakes=2;", b"handshakes=3;")
        with self.assertRaises(suite.SuiteFailure):
            suite.validate_ech(wrong_rotation, "OpenSSL 4.1.1")

    def test_ech_dot_parser_requires_exact_success_and_refusal_summaries(self) -> None:
        expected = {"pass_lines": 6, "confirmed_successes": 5, "confirmed_refusal_summaries": 1}
        self.assertEqual(expected, suite.validate_ech_dot(ech_dot_output(), "OpenSSL 4.1.1"))
        lines = list(suite.DOT_CASES)
        missing = ("\n".join(lines[:-1]) + "\n").encode("ascii")
        duplicate = ("\n".join(lines[:2] + [lines[1]] + lines[2:]) + "\n").encode("ascii")
        changed = ech_dot_output().replace(b"same selected endpoint", b"a different endpoint")
        unexpected_version = b"OpenSSL 4.1.1 1 Dec 2026\n" + ech_dot_output()
        for bad in (missing, duplicate, changed, unexpected_version):
            with self.subTest(bad=bad), self.assertRaises(suite.SuiteFailure):
                suite.validate_ech_dot(bad, "OpenSSL 4.1.1")
        with self.assertRaises(suite.SuiteFailure):
            suite.validate_ech_dot(ech_dot_output(), "OpenSSL 4.1.0")

    def test_peer_parser_rejects_missing_or_duplicate_loss_rows(self) -> None:
        observed = suite.validate_peers(peer_output(), "OpenSSL 3.5.9")
        self.assertEqual(8, observed["strict_cases"])
        missing = peer_output().replace(b"PASS loss curl/retry:", b"OMITTED loss curl/retry:")
        with self.assertRaises(suite.SuiteFailure):
            suite.validate_peers(missing, "OpenSSL 3.5.9")
        duplicate = peer_output().replace(b"PASS loss curl/retry:", b"PASS loss curl/direct:")
        with self.assertRaises(suite.SuiteFailure):
            suite.validate_peers(duplicate, "OpenSSL 3.5.9")

    def quic_output(self) -> bytes:
        def receipt(count, policy):
            return (f"verified QUIC certificates={count} DER=7708 bytes, before validation "
                    f"tx=10682 rx=3700, dropped=1215 bytes, request and response FIN policy={policy}\n")

        return (
            "1/2 armor_quic_pq.test.one ..." + receipt(2, "mldsa_only") + receipt(2, "custom") +
            "OK\n2/2 armor_quic_chain.test.two ..." + receipt(9, "ed25519_only") + receipt(9, "custom") +
            "OK\nAll 2 tests passed.\n"
            "PASS OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026): "
            "ReleaseSafe native fixture; ML-DSA-65 root, ML-DSA-44 intermediate, deterministic Ed25519 leaf\n"
        ).encode("ascii")

    def test_quic_parser_accepts_full_dated_openssl_version(self) -> None:
        self.assertEqual(suite.expected_rows()[5]["expected"],
                         suite.validate_quic(self.quic_output(), "OpenSSL 3.5.9"))

    def test_quic_parser_requires_distinct_exchanges_and_amplification_limit(self) -> None:
        output = self.quic_output()
        one = output.splitlines(keepends=True)[1]
        for changed in (
            output.replace(one, b""),
            output + one,
            output.replace(b"policy=custom", b"policy=mldsa_only", 1),
            output.replace(b"certificates=2", b"certificates=9", 1),
            output.replace(b"dropped=1215", b"dropped=0", 1),
            output.replace(b"dropped=1215", b"dropped=10683", 1),
            output.replace(b"tx=10682", b"tx=11101", 1),
        ):
            with self.subTest(changed=changed), self.assertRaises(suite.SuiteFailure):
                suite.validate_quic(changed, "OpenSSL 3.5.9")

    def test_skip_or_failure_on_either_stream_rejects_zero_exit(self) -> None:
        spec = suite.RowSpec("synthetic.row", ("not-run",), {"expected": True}, "ticket")
        result = suite.ProcessResult(0, b"All 1 test passed.\n", b"SKIP hidden\n")
        self.assertEqual("skip_or_failure_output", suite.validate_row(spec, result)["outcome"])

    def test_source_snapshot_detects_content_drift_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "src" / "root.zig"
            source.parent.mkdir()
            source.write_text("pub const before = true;\n", encoding="utf-8")
            tool = root / "tools" / "driver.py"
            tool.parent.mkdir()
            tool.write_text("pass\n", encoding="utf-8")
            before = suite.snapshot_paths(root, ["src/root.zig", "tools/driver.py"])
            source.write_text("pub const after = true;\n", encoding="utf-8")
            after = suite.snapshot_paths(root, ["src/root.zig", "tools/driver.py"])
            self.assertNotEqual(before["sha256"], after["sha256"])
            link = root / "src" / "linked.zig"
            link.symlink_to(source)
            with self.assertRaises(suite.SuiteFailure):
                suite.snapshot_paths(root, ["src/linked.zig"])

    def test_copy_public_inputs_stays_inside_temporary_root_and_cleans(self) -> None:
        with tempfile.TemporaryDirectory() as source_temp:
            source = Path(source_temp)
            (source / "src").mkdir()
            (source / "src" / "root.zig").write_text("pub const root = true;\n", encoding="utf-8")
            with tempfile.TemporaryDirectory() as destination_temp:
                destination = Path(destination_temp) / "repo"
                destination.mkdir()
                suite.copy_public_inputs(source, destination, ["src/root.zig"])
                self.assertEqual("pub const root = true;\n", (destination / "src/root.zig").read_text())
                root_path = destination
            self.assertFalse(root_path.exists())

    def test_timeout_kills_leader_and_redirected_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            pid_file = Path(temporary) / "child.pid"
            child_code = "import time; time.sleep(60)"
            parent_code = (
                "import pathlib,subprocess,sys,time; "
                f"p=subprocess.Popen([sys.executable,'-c',{child_code!r}],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); time.sleep(60)"
            )
            result = suite.run_process((sys.executable, "-c", parent_code), cwd=Path(temporary),
                                       env=dict(os.environ), timeout_seconds=0.15)
            self.assertTrue(result.timed_out)
            self.assertTrue(pid_file.exists())
            self.assertTrue(wait_gone(int(pid_file.read_text())))
            if result.pid is not None:
                self.assertTrue(wait_gone(result.pid))

    def test_completed_leader_cannot_leave_redirected_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            pid_file = Path(temporary) / "child.pid"
            child_code = "import time; time.sleep(60)"
            parent_code = (
                "import pathlib,subprocess,sys; "
                f"p=subprocess.Popen([sys.executable,'-c',{child_code!r}],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))"
            )
            result = suite.run_process((sys.executable, "-c", parent_code), cwd=Path(temporary),
                                       env=dict(os.environ), timeout_seconds=5)
            self.assertEqual(0, result.returncode)
            self.assertTrue(wait_gone(int(pid_file.read_text())))

    def test_interruption_kills_owned_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            pid_file = Path(temporary) / "child.pid"
            child_code = "import time; time.sleep(60)"
            parent_code = (
                "import pathlib,subprocess,sys,time; "
                f"p=subprocess.Popen([sys.executable,'-c',{child_code!r}],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); time.sleep(60)"
            )
            original_popen = subprocess.Popen
            launched: list[subprocess.Popen[bytes]] = []

            def launch(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
                proc = original_popen(*args, **kwargs)
                original_communicate = proc.communicate
                calls = 0

                def interrupted_communicate(*cargs: Any, **ckwargs: Any) -> tuple[bytes | None, bytes | None]:
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        deadline = time.monotonic() + 2.0
                        while time.monotonic() < deadline:
                            if pid_file.is_file():
                                try:
                                    if int(pid_file.read_text()) > 0:
                                        break
                                except (OSError, ValueError):
                                    pass
                            time.sleep(0.01)
                        else:
                            raise AssertionError("child did not publish its pid")
                        raise KeyboardInterrupt
                    return original_communicate(*cargs, **ckwargs)

                proc.communicate = interrupted_communicate  # type: ignore[method-assign]
                launched.append(proc)
                return proc

            with mock.patch.object(suite.subprocess, "Popen", side_effect=launch):
                with self.assertRaises(KeyboardInterrupt):
                    suite.run_process((sys.executable, "-c", parent_code), cwd=Path(temporary),
                                      env=dict(os.environ), timeout_seconds=5)
            self.assertTrue(pid_file.exists())
            self.assertTrue(wait_gone(int(pid_file.read_text())))
            self.assertTrue(wait_gone(launched[0].pid))

    def test_receipt_and_argument_errors_redact_paths_and_child_output(self) -> None:
        sentinel = "/tmp/ARMOR_PEER_SECRET_PATH_SENTINEL"
        spec = suite.RowSpec("synthetic.row", (sentinel,), {"expected": True}, "ticket")
        failed_row = suite.validate_row(
            spec,
            suite.ProcessResult(7, f"private {sentinel}".encode(), b"fixture material"),
        )
        receipt = suite.make_receipt(status="failed", error_code="row_failed", versions={},
                                     sources=None, rows=[failed_row])
        encoded = suite.json.dumps(receipt, sort_keys=True, separators=(",", ":"))
        self.assertNotIn(sentinel, encoded)
        self.assertNotIn("fixture material", encoded)

        stdout = io.StringIO()
        stderr = io.StringIO()
        parser = suite.build_parser()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                parser.parse_args(["--unknown-option", sentinel])
        self.assertEqual(2, raised.exception.code)
        self.assertEqual("", stderr.getvalue())
        self.assertNotIn(sentinel, stdout.getvalue())
        parsed = suite.json.loads(stdout.getvalue())
        self.assertEqual("invalid_arguments", parsed["error_code"])

        missing_stdout = io.StringIO()
        missing_stderr = io.StringIO()
        with contextlib.redirect_stdout(missing_stdout), contextlib.redirect_stderr(missing_stderr):
            with self.assertRaises(SystemExit) as missing:
                parser.parse_args(["--armor", sentinel])
        self.assertEqual(2, missing.exception.code)
        self.assertEqual("", missing_stderr.getvalue())
        self.assertNotIn(sentinel, missing_stdout.getvalue())
        self.assertEqual("invalid_arguments", suite.json.loads(missing_stdout.getvalue())["error_code"])


if __name__ == "__main__":
    unittest.main()
