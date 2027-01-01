"""Unit tests for scripts/security/poll_stix_feed.py."""
from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "security"))
sys.path.insert(0, str(ROOT / "agents" / "verifier" / "verification"))

import poll_stix_feed  # noqa: E402
import stix_feed  # noqa: E402


class PollStixFeedTests(unittest.TestCase):
    def test_format_json_each_row_matches_ioc_cache_columns(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
        ioc = stix_feed.NormalizedIOC(
            ioc_type="ip",
            ioc_value="203.0.113.42",
            confidence=85,
            source="otx",
            expires_at=future,
            labels=("scanner",),
        )
        raw = poll_stix_feed.format_json_each_row([ioc]).strip()
        row = json.loads(raw)
        self.assertEqual(
            set(row.keys()),
            {"ioc_type", "ioc_value", "confidence", "source", "expires_at"},
        )
        self.assertEqual(row["ioc_value"], "203.0.113.42")
        self.assertEqual(row["confidence"], 85)

    def test_format_empty_returns_empty_string(self) -> None:
        self.assertEqual(poll_stix_feed.format_json_each_row([]), "")

    def test_fetch_bundle_rejects_non_http_scheme(self) -> None:
        with self.assertRaises(ValueError):
            poll_stix_feed.fetch_bundle("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
