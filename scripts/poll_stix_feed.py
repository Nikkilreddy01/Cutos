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
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "verifier" / "verification"))

import stix_feed  # noqa: E402


def fetch_bundle(url: str, *, token: str | None = None, timeout: int = 15) -> dict[str, Any]:
    """Fetch a STIX 2.1 JSON bundle from an HTTPS/HTTP endpoint."""
    if not url.startswith(("https://", "http://")):
        raise ValueError("Feed URL must use http:// or https://")
    headers = {"Accept": "application/taxii+json;version=2.1, application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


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
    args = parser.parse_args()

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
