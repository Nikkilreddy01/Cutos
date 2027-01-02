#!/usr/bin/env python3
"""
Poll a STIX 2.1 threat-intelligence feed and prepare IOC rows for ClickHouse.

Supports dry-run JSONL output or direct HTTP POST into ClickHouse `ioc_cache`
using `FORMAT JSONEachRow`. Reads optional bearer token from `STIX_FEED_TOKEN`.
"""
from __future__ import annotations

import argparse
import urllib.parse
from datetime import datetime, timedelta, timezone
import json
import os
import sys
import urllib.request
import urllib.error
import time
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "agents" / "verifier" / "verification"))

import stix_feed  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        # Never forward the feed credential to another endpoint.
        return None


def fetch_bundle(url: str, *, token: str | None = None, timeout: int = 15,
                 cursor=None, provider="stix", data=None) -> dict[str, Any] | None:
    if not url.startswith(("https://", "http://")) or (token and not url.startswith("https://")):
        raise ValueError("Use HTTP(S) and HTTPS for authenticated feeds")
    headers = {"Accept": "application/taxii+json;version=2.1, application/json"}
    if provider in ("otx", "misp", "urlhaus"):
        headers = {"Accept": "application/json"}
        if data:
            headers["Content-Type"] = "application/json"
        if token:
            headers[{"otx": "X-OTX-API-KEY", "misp": "Authorization", "urlhaus": "Auth-Key"}[provider]] = token
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    if cursor and cursor.get("etag"):
        headers["If-None-Match"] = cursor["etag"]
    req = urllib.request.Request(url, headers=headers, data=data)
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(3):
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = resp.read(8 * 1024 * 1024 + 1)
                if len(data) > 8 * 1024 * 1024:
                    raise ValueError("feed exceeds 8 MiB")
                if cursor is not None:
                    cursor["etag"] = resp.headers.get("ETag")
                return json.loads(data)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 304 and headers.get("If-None-Match"):
                return None
            if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def format_json_each_row(items: list[stix_feed.NormalizedIOC]) -> str:
    """Serialize normalized IOCs into ClickHouse JSONEachRow format."""
    rows = []
    for item in items:
        rows.append(
            json.dumps(
                {
                    "ioc_type": item.ioc_type,
                    "ioc_value": item.ioc_value,
                    "confidence": item.confidence,
                    "source": item.source,
                    "expires_at": item.expires_at,
                }
            )
        )
    return "\n".join(rows) + ("\n" if rows else "")


def push_to_clickhouse(
    payload: str,
    *,
    ch_url: str,
    database: str,
    user: str | None = None,
    password: str | None = None,
    timeout: int = 15,
) -> int:
    """Insert JSONEachRow payload into ClickHouse ioc_cache over HTTP."""
    if not payload.strip():
        return 0
    query = f"INSERT INTO {database}.ioc_cache FORMAT JSONEachRow"
    target = f"{ch_url.rstrip('/')}/?query={urllib.request.quote(query, safe='')}"
    headers = {"Content-Type": "application/json"}
    if user:
        headers["X-ClickHouse-User"] = user
    if password:
        headers["X-ClickHouse-Key"] = password
    req = urllib.request.Request(target, data=payload.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        resp.read()
        return resp.status


def page_url(url, **parameters):
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query.update(parameters)
    return parts._replace(query=urllib.parse.urlencode(query)).geturl()


KINDS = {"ip-src": "ip", "ip-dst": "ip", "ipv4": "ip", "ipv6": "ip",
         "domain": "domain", "hostname": "domain", "url": "url",
         "sha256": "sha256", "sha1": "sha1", "md5": "md5",
         "filehash-sha256": "sha256", "filehash-sha1": "sha1", "filehash-md5": "md5"}


def native_rows(provider, page):
    if provider == "misp":
        for row in page["response"]["Attribute"]:
            if row.get("deleted") in (False, 0, "0") and row.get("to_ids") in (True, 1, "1"):
                yield row["type"], row["value"], None
    elif provider == "otx":
        for pulse in page["results"]:
            for row in pulse["indicators"]:
                if row.get("is_active", True) in (True, 1, "1"):
                    yield row["type"], row["indicator"], row.get("expiration")
    elif provider == "urlhaus":
        if page["query_status"] != "ok":
            raise ValueError("URLhaus request failed")
        for row in page["urls"]:
            if row["url_status"] == "online":
                yield "url", row["url"], None


def poll_native(args, token):
    # Finish the bounded snapshot before writing any records. Never follow
    # provider-supplied URLs with a credential, even on the same host.
    provider = args.provider
    found = {}
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(days=max(1, args.ttl_days))
    seen = set()
    url = args.feed_url
    for number in range(1, 9):
        data = None
        if provider == "misp":
            data = json.dumps(dict(returnFormat="json", limit=500, page=number,
                                   to_ids=True, deleted=False)).encode()
        elif provider == "otx":
            url = page_url(args.feed_url, page=number, limit=20)
        page = fetch_bundle(url, token=token, provider=provider, data=data)
        if provider == "taxii":
            if not isinstance(page.get("objects"), list):
                raise ValueError("Missing TAXII objects")
            rows = stix_feed.parse_stix_bundle({"type": "bundle", "objects": page["objects"]},
                source=args.source, min_confidence=args.min_confidence,
                default_ttl_days=args.ttl_days, now=now)
            for row in rows:
                key = row.ioc_type, row.ioc_value
                if key not in found or found[key].confidence < row.confidence:
                    found[key] = row
        else:
            for kind, raw, until in native_rows(provider, page):
                typ = KINDS.get(kind.lower())
                if not typ or not isinstance(raw, str) or args.min_confidence > 70:
                    continue
                value = stix_feed._validate_ioc_value(typ, raw)
                end = stix_feed._parse_iso_timestamp(until) if until else expiry
                if value and end and end > now:
                    found[typ, value] = stix_feed.NormalizedIOC(
                        typ, value, 70, args.source, min(end, expiry).isoformat())
        if len(found) > 50000:
            raise ValueError("Feed exceeds indicator budget")
        if provider == "taxii" and page.get("more"):
            nxt = page.get("next")
            if not isinstance(nxt, str) or not nxt or len(nxt) > 2048 or nxt in seen:
                raise ValueError("Invalid TAXII continuation")
            seen.add(nxt)
            url = page_url(args.feed_url, next=nxt)
        elif provider == "otx" and page.get("next"):
            continue
        elif provider == "misp" and len(page["response"]["Attribute"]) >= 500:
            continue
        else:
            return list(found.values())
    raise ValueError("Feed exceeds eight pages, narrow the configured query")


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll a STIX 2.1 feed into Cutos ioc_cache.")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--feed-url", help="STIX/TAXII JSON bundle URL")
    source_group.add_argument("--input-file", type=Path, help="Local STIX 2.1 JSON bundle file")
    parser.add_argument("--source", default="stix-feed", help="Fallback IOC source label")
    parser.add_argument("--min-confidence", type=int, default=60)
    parser.add_argument("--ttl-days", type=int, default=30)
    parser.add_argument("--ch-url", default=os.getenv("CH_URL", "http://clickhouse:8123"))
    parser.add_argument("--database", default=os.getenv("CLICKHOUSE_DB", "clif_logs"))
    parser.add_argument("--dry-run", action="store_true", help="Print JSONEachRow payload instead of inserting")
    parser.add_argument("--state", type=Path, help="SQLite checkpoint for scheduled HTTP snapshots")
    providers = ("stix", "taxii", "otx", "misp", "urlhaus")
    parser.add_argument("--provider", choices=providers, default=os.getenv("FEED_PROVIDER", "stix"))
    args = parser.parse_args()
    if args.provider not in providers or (args.input_file and args.provider != "stix"):
        parser.error("Use a supported provider and --feed-url for native feeds")
    cursor = {}
    state = None
    if args.provider == "stix" and args.state and args.feed_url and not args.dry_run:
        key = hashlib.sha256(json.dumps([args.feed_url, args.source, args.min_confidence,
                                        args.ttl_days, args.ch_url, args.database]).encode()).hexdigest()
        state = sqlite3.connect(args.state)
        state.execute("CREATE TABLE IF NOT EXISTS feeds (id TEXT PRIMARY KEY, etag TEXT)")
        prior = state.execute("SELECT etag FROM feeds WHERE id=?", (key,)).fetchone()
        if prior:
            cursor["etag"] = prior[0]

    if args.provider != "stix":
        iocs = poll_native(args, os.getenv("STIX_FEED_TOKEN"))
    else:
        if args.input_file:
            bundle = json.loads(args.input_file.read_text(encoding="utf-8"))
        else:
            bundle = fetch_bundle(args.feed_url, token=os.getenv("STIX_FEED_TOKEN"), cursor=cursor)
            if bundle is None:
                return 0

        iocs = stix_feed.parse_stix_bundle(
            bundle,
            source=args.source,
            min_confidence=args.min_confidence,
            default_ttl_days=args.ttl_days,
        )
    payload = format_json_each_row(iocs)

    if args.dry_run:
        sys.stdout.write(payload)
        return 0

    status = push_to_clickhouse(
        payload,
        ch_url=args.ch_url,
        database=args.database,
        user=os.getenv("CLICKHOUSE_USER"),
        password=os.getenv("CLICKHOUSE_PASSWORD"),
    )
    if state is not None:
        with state:
            state.execute("INSERT OR REPLACE INTO feeds VALUES (?,?)", (key, cursor.get("etag")))
        state.close()
    print(f"Inserted {len(iocs)} IOC(s) (HTTP {status})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
