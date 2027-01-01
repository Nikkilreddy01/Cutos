"""Unit tests for scripts/ops/sizing_estimator.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import sizing_estimator  # noqa: E402


class SizingEstimatorTests(unittest.TestCase):
    def test_scales_linearly_with_eps(self) -> None:
        small = sizing_estimator.estimate_sizing(eps=10_000)
        large = sizing_estimator.estimate_sizing(eps=50_000)
        self.assertAlmostEqual(
            large["ingestion"]["raw_gb_per_day"],
            small["ingestion"]["raw_gb_per_day"] * 5,
            places=1,
        )
        self.assertGreaterEqual(large["topology"]["triage_replicas"], small["topology"]["triage_replicas"])
        self.assertEqual(small["topology"]["clickhouse_keeper_nodes"], 3)

    def test_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            sizing_estimator.estimate_sizing(eps=0)
        with self.assertRaises(ValueError):
            sizing_estimator.estimate_sizing(eps=100, compression_ratio=0.5)


if __name__ == "__main__":
    unittest.main()
