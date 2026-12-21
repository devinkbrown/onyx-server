#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Focused validation for the bounded custody service load harness."""
import argparse
import signal
import unittest

import armor_custody_service_load as load


class ServiceLoadValidation(unittest.TestCase):
    def test_job_bounds_and_cohort_alignment(self):
        for value in ("16", "64", "256"):
            with self.subTest(value=value):
                self.assertEqual(load.parse_jobs(value), int(value))
        for value in ("0", "15", "17", "255", "260", "-4", "many", "64.0"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                load.parse_jobs(value)

    def test_job_validator_rejects_booleans_and_nonintegers(self):
        for value in (True, False, 16.0, "16", 12, 260):
            with self.subTest(value=value):
                self.assertFalse(load.valid_jobs(value))

    def test_aggregate_uses_nearest_rank_and_keeps_only_summary_fields(self):
        report = load.aggregate(list(range(1, 101)))
        self.assertEqual(report, {"count": 100, "p50_ns": 50, "p95_ns": 95, "max_ns": 100})
        self.assertEqual(set(report), {"count", "p50_ns", "p95_ns", "max_ns"})

    def test_aggregate_rejects_empty_or_invalid_samples(self):
        for samples in ([], [1, -1], [True], [1.0]):
            with self.subTest(samples=samples), self.assertRaises(load.custody.HarnessFailure):
                load.aggregate(samples)

    def test_sigterm_handler_raises_keyboard_interrupt(self):
        with self.assertRaises(KeyboardInterrupt):
            load.handle_sigterm(signal.SIGTERM, None)


if __name__ == "__main__":
    unittest.main()
