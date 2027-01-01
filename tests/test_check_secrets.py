"""Unit tests for scripts/security/check_secrets.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import check_secrets  # noqa: E402


class CheckSecretsTests(unittest.TestCase):
    def test_detects_token_and_never_echoes_value(self) -> None:
        fake = "ghp_" + ("A1b2C3d4" * 4)
        findings = check_secrets.scan_text(f"TOKEN={fake}\n", "sample.env")
        self.assertEqual(len(findings), 1)
        self.assertIn("github_token", findings[0])
        self.assertNotIn(fake, findings[0])

    def test_k8s_placeholder_passes_but_literal_fails(self) -> None:
        ok = "  CLICKHOUSE_PASSWORD: \"REPLACE_ME_PASSWORD\"\n"
        bad = "  CLICKHOUSE_PASSWORD: \"super_real_value_123\"\n"
        self.assertEqual(check_secrets.scan_text(ok, "k8s/base/secrets/credentials.yaml"), [])
        self.assertEqual(
            len(check_secrets.scan_text(bad, "k8s/base/secrets/credentials.yaml")),
            1,
        )


if __name__ == "__main__":
    unittest.main()
