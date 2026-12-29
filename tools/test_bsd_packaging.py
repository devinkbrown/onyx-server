# SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Structural checks for OpenBSD, FreeBSD, and macOS service packaging."""
from pathlib import Path
import plistlib
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BsdAndMacosPackagingTest(unittest.TestCase):
    def test_shell_syntax_rc_scripts(self):
        for rel in ("etc/rc.d/onyx_server", "etc/rc.d/onyx_server.freebsd"):
            with self.subTest(script=rel):
                res = subprocess.run(
                    ["sh", "-n", str(ROOT / rel)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_openbsd_funcs_only_sourcing(self):
        script = ROOT / "etc/rc.d/onyx_server"
        res = subprocess.run(
            ["sh", "-c", 'FUNCS_ONLY=1; . "$1"; printf "%s\\n" "$daemon"', "_", str(script)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "/usr/local/libexec/onyx-server-helper")

    def test_freebsd_rc_invariants(self):
        text = (ROOT / "etc/rc.d/onyx_server.freebsd").read_text(encoding="utf-8")
        for needle in (
            "# PROVIDE: onyx_server",
            "configtest",
            "start_precmd",
            "--check-config",
            "_onyx",
            "USR2",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_macos_launchd_plist_invariants(self):
        raw = (ROOT / "etc/launchd/org.onyx.onyx-server.plist").read_bytes()
        data = plistlib.loads(raw)
        self.assertEqual(data["Label"], "org.onyx.onyx-server")
        self.assertEqual(data["UserName"], "_onyx")
        self.assertEqual(data["GroupName"], "_onyx")
        self.assertEqual(
            data["ProgramArguments"],
            ["/usr/local/bin/onyx-server", "/usr/local/etc/onyx-server/onyx-server.toml"],
        )
        self.assertEqual(data["KeepAlive"], {"SuccessfulExit": False})
        self.assertGreaterEqual(data["SoftResourceLimits"]["NumberOfFiles"], 8192)


if __name__ == "__main__":
    unittest.main()
