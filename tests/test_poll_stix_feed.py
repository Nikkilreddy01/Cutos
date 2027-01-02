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



class ScheduledFeedTests(unittest.TestCase):
    def test_no_checkpoint_on_failed_insert_then_conditional_get(self):
        import sqlite3
        from unittest.mock import patch
        bundle = json.dumps({"type":"bundle","objects":[{"type":"indicator",
            "pattern":"[ipv4-addr:value = '192.0.2.17']","confidence":90}]}).encode()
        with sqlite3.connect(":memory:") as db, patch.object(poll_stix_feed,"download") as fetch, \
                patch.object(poll_stix_feed.time, "sleep"):
            feed = {"name":"fixture","url":"https://example.test/feed"}
            fetch.side_effect=[TimeoutError(), (bundle,"first"), (bundle,"first"), (None,"first")]
            def fail(_):
                raise TimeoutError
            with self.assertRaises(TimeoutError):
                poll_stix_feed.sync_feed(db,feed,fail)
            rows=[]
            self.assertEqual(poll_stix_feed.sync_feed(db,feed,rows.append),1)
            self.assertIsNone(fetch.call_args.kwargs["etag"])
            self.assertEqual(poll_stix_feed.sync_feed(db,feed,rows.append),0)
            self.assertEqual(fetch.call_args.kwargs["etag"],"first")
            self.assertEqual(len(rows),1)

    def test_plaintext_token_refused(self):
        with self.assertRaises(ValueError):
            poll_stix_feed.download("http://example.test/", "fixture")


if __name__ == "__main__":
    unittest.main()
