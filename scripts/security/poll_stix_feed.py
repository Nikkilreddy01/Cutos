#!/usr/bin/env python3
"""
Poll a STIX 2.1 threat-intelligence feed and prepare IOC rows for ClickHouse.

Supports dry-run JSONL output or direct HTTP POST into ClickHouse `ioc_cache`
using `FORMAT JSONEachRow`. Reads optional bearer token from `STIX_FEED_TOKEN`.
"""
from __future__ import annotations

import argparse
import json
import os
import hashlib
import re
import sqlite3
import time
import urllib.error
from urllib.parse import urlsplit
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "agents" / "verifier" / "verification"))

import stix_feed  # noqa: E402


MAX_BYTES = 8 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, token=None, timeout=15, etag=None):
    origin = urlsplit(url)
    if (origin.scheme not in {"http", "https"} or not origin.hostname or origin.username
            or (token and origin.scheme != "https")):
        raise ValueError("Expected a feed URL without embedded credentials. Tokens require HTTPS.")
    headers = {"Accept": "application/taxii+json;version=2.1, application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as resp:
            data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("Feed exceeds 8 MiB")
            return data, resp.headers.get("ETag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304 and etag:
            return None, etag
        raise


def fetch_bundle(url: str, *, token: str | None = None, timeout: int = 15) -> dict[str, Any]:
    return json.loads(download(url, token, timeout)[0])


def sync_feed(db, feed, send, now=None):
    """Persist the cursor only after ClickHouse has accepted the whole response."""
    now = time.time() if now is None else now
    name, url = feed["name"], feed["url"]
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name):
        raise ValueError("Invalid feed name")
    ttl = int(feed.get("ttl_days", 30))
    confidence = int(feed.get("min_confidence", 60))
    if not (1 <= ttl <= 365 and 0 <= confidence <= 100):
        raise ValueError("Invalid feed settings")
    token = os.environ[feed["token_env"]] if feed.get("token_env") else None
    key = hashlib.sha256(json.dumps([name, url, ttl, confidence]).encode()).hexdigest()
    db.execute("CREATE TABLE IF NOT EXISTS feeds(id TEXT PRIMARY KEY, etag TEXT, digest TEXT, refreshed REAL)")
    old = db.execute("SELECT etag,digest,refreshed FROM feeds WHERE id=?", (key,)).fetchone()
    # Refresh before the default TTL even if a provider reuses the same ETag.
    recent = old and 0 <= now-old[2] < ttl*43200
    for attempt in range(3):
        try:
            data, etag = download(url, token, etag=old[0] if recent else None)
            break
        except urllib.error.HTTPError as exc:
            if attempt == 2 or exc.code not in (429, 500, 502, 503, 504):
                raise
            retry = exc.headers.get("Retry-After", "")
            if retry and (not retry.isdecimal() or int(retry)>30):
                raise
            time.sleep(max(2**attempt, int(retry or 0)))
        except (OSError, urllib.error.URLError):
            if attempt == 2:
                raise
            time.sleep(2**attempt)
    if data is None:
        return 0
    digest = hashlib.sha256(data).hexdigest()
    if recent and old[1] == digest:
        return 0
    bundle = json.loads(data)
    if bundle.get("more") or bundle.get("next"):
        raise ValueError("Paginated response requires a provider cursor")
    if "type" not in bundle and isinstance(bundle.get("objects"), list):
        bundle["type"] = "bundle"
    rows = stix_feed.parse_stix_bundle(bundle, source=name, default_ttl_days=ttl, min_confidence=confidence)
    if rows:
        send(format_json_each_row(rows))
    with db:
        db.execute("INSERT OR REPLACE INTO feeds VALUES (?,?,?,?)", (key,etag,digest,now))
    return len(rows)


def run_feeds(args):
    config = json.loads(args.feeds.read_text())
    if not isinstance(config,list) or not 1 <= len(config) <= 32 or args.dry_run:
        raise ValueError("Supply 1–32 feeds. Use --feed-url for dry runs.")
    if args.interval and args.interval < 60:
        raise ValueError("Minimum polling interval is 60 seconds")
    def send(payload):
        push_to_clickhouse(payload, ch_url=args.ch_url, database=args.database,
                           user=os.getenv("CLICKHOUSE_USER"), password=os.getenv("CLICKHOUSE_PASSWORD"))
    db = sqlite3.connect(args.state)
    try:
        while True:
            failed = False
            for index, feed in enumerate(config):
                try:
                    count = sync_feed(db, feed, send)
                    print(f"Feed {index} inserted {count} indicators", flush=True)
                except Exception as error:
                    failed = True
                    print(f"Feed {index} failed ({type(error).__name__})", file=sys.stderr)
            if not args.interval:
                return int(failed)
            time.sleep(args.interval)
    finally:
        db.close()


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
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", database):
        raise ValueError("Invalid database")
    query = f"INSERT INTO {database}.ioc_cache FORMAT JSONEachRow"
    target = f"{ch_url.rstrip('/')}/?date_time_input_format=best_effort&query={urllib.request.quote(query, safe='')}"
    headers = {"Content-Type": "application/json"}
    if user:
        headers["X-ClickHouse-User"] = user
    if password:
        headers["X-ClickHouse-Key"] = password
    req = urllib.request.Request(target, data=payload.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as resp:  # noqa: S310
        resp.read()
        return resp.status


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll a STIX 2.1 feed into Cutos ioc_cache.")
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--feeds", type=Path, help='JSON array of {name, url, token_env?, ttl_days?, min_confidence?}')
    parser.add_argument("--interval", type=int, default=0, help="Repeat --feeds every N seconds (0 runs once)")
    parser.add_argument("--state", type=Path, default=Path("feeds.sqlite3"))
    source_group.add_argument("--feed-url", help="STIX/TAXII JSON bundle URL")
    source_group.add_argument("--input-file", type=Path, help="Local STIX 2.1 JSON bundle file")
    parser.add_argument("--source", default="stix-feed", help="Fallback IOC source label")
    parser.add_argument("--min-confidence", type=int, default=60)
    parser.add_argument("--ttl-days", type=int, default=30)
    parser.add_argument("--ch-url", default=os.getenv("CH_URL", "http://clickhouse:8123"))
    parser.add_argument("--database", default=os.getenv("CLICKHOUSE_DB", "clif_logs"))
    parser.add_argument("--dry-run", action="store_true", help="Print JSONEachRow payload instead of inserting")
    args = parser.parse_args()

    if args.feeds:
        return run_feeds(args)
    if args.interval:
        parser.error("--interval requires --feeds")
    if args.input_file:
        bundle = json.loads(args.input_file.read_text(encoding="utf-8"))
    else:
        bundle = fetch_bundle(args.feed_url, token=os.getenv("STIX_FEED_TOKEN"))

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
    print(f"Inserted {len(iocs)} IOC(s) (HTTP {status})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
