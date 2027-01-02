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


class ProviderTests(unittest.TestCase):
    def poll(self, provider, *pages):
        from types import SimpleNamespace
        from unittest.mock import patch
        args = SimpleNamespace(provider=provider, feed_url="https://example.org/objects?filter=active",
                               source="fixture", min_confidence=60, ttl_days=1)
        with patch.object(poll_stix_feed, "fetch_bundle", side_effect=pages) as fetch:
            rows = poll_stix_feed.poll_native(args, "fixture")
            return rows, fetch.call_args_list

    def test_taxii(self):
        item = dict(type="indicator", pattern="[domain-name:value = 'example.org']")
        first = dict(objects=[item], more=True, next="a&b")
        rows, calls = self.poll("taxii", first, dict(objects=[dict(item, confidence=95)]))
        self.assertEqual([r.confidence for r in rows], [95])
        self.assertIn("filter=active&next=a%26b", calls[1].args[0])
        with self.assertRaises(ValueError):
            self.poll("taxii", first, first)

    def test_otx_and_urlhaus(self):
        items = [dict(type="IPv4", indicator="192.0.2.15"),
                 dict(type="domain", indicator="expired.test", expiration="2000-01-01T00:00:00Z")]
        rows, calls = self.poll("otx", dict(results=[dict(indicators=items)], next="https://other.test"),
                                dict(results=[]))
        self.assertEqual([r.ioc_value for r in rows], ["192.0.2.15"])
        self.assertTrue(calls[1].args[0].startswith("https://example.org/objects?"))
        urls = [dict(url="https://example.org/" + status, url_status=status) for status in ("online", "offline")]
        rows, _ = self.poll("urlhaus", dict(query_status="ok", urls=urls))
        self.assertEqual([r.ioc_value for r in rows], ["https://example.org/online"])

    def test_misp(self):
        items = [dict(type="domain", value=f"record{i}.test", deleted=d, to_ids=t)
                 for i, (d, t) in enumerate([(False, True), (True, True), (False, False)])]
        rows, calls = self.poll("misp", dict(response=dict(Attribute=items)))
        self.assertEqual([r.ioc_value for r in rows], ["record0.test"])
        self.assertEqual(json.loads(calls[0].kwargs["data"])["page"], 1)

    def test_provider_headers(self):
        from unittest.mock import patch
        for provider, header in [("otx", "x-otx-api-key"), ("misp", "authorization"), ("urlhaus", "auth-key")]:
            with patch.object(poll_stix_feed.urllib.request, "build_opener") as build:
                opener = build.return_value
                opener.open.return_value.__enter__.return_value.read.return_value = b"{}"
                poll_stix_feed.fetch_bundle("https://example.org/", token="fixture", provider=provider)
                headers = dict((k.lower(), v) for k, v in opener.open.call_args.args[0].header_items())
                self.assertEqual(headers[header], "fixture")
                self.assertEqual(list(headers.values()).count("fixture"), 1)


if __name__ == "__main__":
    unittest.main()
