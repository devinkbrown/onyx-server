# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic, local tests for the controlled Linux ACME Helix fixture."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import armor_acme_helix as helix  # noqa: E402
import armor_acme_interop as interop  # noqa: E402


class HelixHarnessTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_ari_baseline_requires_one_advisory_one_read_and_not_due(self):
        log = f"{helix.ADVISORY_MARKER}\n{helix.NOT_DUE_MARKER}\n"
        self.assertEqual(helix.validate_initial_advice(log, 1), 1)
        with self.assertRaisesRegex(helix.FixtureFailure, "exactly one ARI advisory"):
            helix.validate_initial_advice(log + helix.ADVISORY_MARKER, 1)
        with self.assertRaisesRegex(helix.FixtureFailure, "exactly one ARI renewalInfo GET"):
            helix.validate_initial_advice(log, 2)
        with self.assertRaisesRegex(helix.FixtureFailure, "not-due check"):
            helix.validate_initial_advice(helix.ADVISORY_MARKER, 1)

    def test_adoption_requires_new_not_due_check_and_no_second_read(self):
        log = f"{helix.ADVISORY_MARKER}\n{helix.NOT_DUE_MARKER}\n{helix.NOT_DUE_MARKER}\n"
        self.assertEqual(helix.validate_adoption_advice(log, 1, 1), 2)
        with self.assertRaisesRegex(helix.FixtureFailure, "not-due check after Helix"):
            helix.validate_adoption_advice(f"{helix.ADVISORY_MARKER}\n{helix.NOT_DUE_MARKER}\n", 1, 1)
        with self.assertRaisesRegex(helix.FixtureFailure, "re-polled Pebble"):
            helix.validate_adoption_advice(log, 1, 2)

    def test_ari_config_is_tls_alpn_only_with_one_day_local_threshold(self):
        config = self.root / "onyx.toml"
        interop.write_config_for_threshold(
            config,
            irc_port=16667,
            tls_port=16668,
            metrics_port=16669,
            http_port=16670,
            api_port=16671,
            api_cert=self.root / "api.pem",
            account_key=self.root / "account.pem",
            mode="tls-alpn-01",
            renew_before_days=1,
            dns_hook=None,
            renewal_info=True,
            check_interval="2s",
        )
        text = config.read_text(encoding="ascii")
        self.assertIn('challenge = "tls-alpn-01"', text)
        self.assertIn("renew_before_days = 1", text)
        self.assertIn("renewal_info = true", text)

    def test_child_group_cleanup_kills_descendants(self):
        marker = self.root / "descendant-survived"
        started = self.root / "descendant-started"
        child_code = (
            "import time; time.sleep(0.7); "
            f"open({str(marker)!r}, 'w', encoding='ascii').write('survived')"
        )
        parent_code = (
            "import subprocess,sys,time; "
            "subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
            "open(sys.argv[2], 'w', encoding='ascii').write('ready'); time.sleep(60)"
        )
        log = self.root / "child.log"
        with helix.child_group(
            log,
            sys.executable,
            "-c",
            parent_code,
            child_code,
            str(started),
            cwd=self.root,
            env=os.environ.copy(),
        ) as (child, group_id):
            self.assertEqual(os.getpgid(child.pid), group_id)
            deadline = time.monotonic() + 1
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(started.exists())
        self.assertIsNotNone(child.poll())
        time.sleep(0.8)
        self.assertFalse(marker.exists())

    def test_cli_help_exposes_issuer_and_pebble_options(self):
        result = subprocess.run(
            [sys.executable, str(Path(helix.__file__).resolve()), "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--issuer {ecdsa,mldsa}", result.stdout)
        self.assertIn("--pebble", result.stdout)
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
