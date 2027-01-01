"""Unit tests for agents/hunter/monitoring/drift_math.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "hunter" / "monitoring"))

import drift_math  # noqa: E402


class DriftMathTests(unittest.TestCase):
    def test_identical_distributions_have_zero_drift(self) -> None:
        sample = [0.1, 0.2, 0.25, 0.3, 0.35, 0.4, 0.5, 0.6, 0.7, 0.8]
        result = drift_math.evaluate_drift(sample, sample)
        self.assertEqual(result["psi"], 0.0)
        self.assertEqual(result["kl_divergence"], 0.0)
        self.assertEqual(result["mean_shift"], 0.0)
        self.assertFalse(result["drift_detected"])

    def test_shifted_distribution_triggers_drift(self) -> None:
        baseline = [0.05, 0.1, 0.12, 0.15, 0.18, 0.2, 0.22, 0.25, 0.28, 0.3]
        current = [0.65, 0.7, 0.72, 0.78, 0.8, 0.82, 0.85, 0.88, 0.92, 0.95]
        result = drift_math.evaluate_drift(baseline, current)
        self.assertTrue(result["drift_detected"])
        self.assertGreater(float(result["psi"]), 0.2)
        self.assertGreater(float(result["mean_shift"]), 0.1)

    def test_empty_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            drift_math.psi([], [1.0, 2.0])


if __name__ == "__main__":
    unittest.main()
