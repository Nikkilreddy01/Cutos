"""Unit tests for agents/verifier/verification/stix_feed.py."""
from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "verifier" / "verification"))

import stix_feed  # noqa: E402


class StixFeedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2027, 1, 2, 0, 0, 0, tzinfo=timezone.utc)
        self.future = (self.now + timedelta(days=7)).isoformat()
        self.past = (self.now - timedelta(days=1)).isoformat()

    def test_extract_pattern_iocs_supports_core_types(self) -> None:
        pattern = (
            "[ipv4-addr:value = '203.0.113.10'] OR "
            "[domain-name:value = 'Evil.Example.COM'] OR "
            "[url:value = 'https://evil.example.com/dropper'] OR "
            "[file:hashes.'SHA-256' = '" + ("a" * 64) + "']"
        )
        parsed = stix_feed.extract_pattern_iocs(pattern)
        self.assertEqual(
            parsed,
            [
                ("ip", "203.0.113.10"),
                ("domain", "evil.example.com"),
                ("url", "https://evil.example.com/dropper"),
                ("sha256", "a" * 64),
            ],
        )

    def test_extract_pattern_iocs_rejects_invalid_values(self) -> None:
        pattern = (
            "[ipv4-addr:value = '999.999.999.999'] OR "
            "[file:hashes.'SHA-256' = 'not-a-hash'] OR "
            "[url:value = 'ftp://unsupported.example/file']"
        )
        self.assertEqual(stix_feed.extract_pattern_iocs(pattern), [])

    def test_parse_stix_bundle_filters_and_deduplicates(self) -> None:
        bundle = {
            "type": "bundle",
            "id": "bundle--test",
            "objects": [
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.5']",
                    "confidence": 60,
                    "valid_until": self.future,
                    "labels": ["c2"],
                },
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.5']",
                    "confidence": 92,
                    "valid_until": self.future,
                    "labels": ["c2", "high-confidence"],
                },
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.6']",
                    "confidence": 20,
                    "valid_until": self.future,
                },
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.7']",
                    "confidence": 95,
                    "valid_until": self.past,
                },
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.8']",
                    "confidence": 99,
                    "revoked": True,
                    "valid_until": self.future,
                },
            ],
        }
        items = stix_feed.parse_stix_bundle(bundle, source="misp", min_confidence=50, now=self.now)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].ioc_value, "198.51.100.5")
        self.assertEqual(items[0].confidence, 92)
        self.assertEqual(items[0].source, "misp")

    def test_invalid_bundle_type_raises(self) -> None:
        with self.assertRaises(ValueError):
            stix_feed.parse_stix_bundle({"type": "indicator"})


if __name__ == "__main__":
    unittest.main()
