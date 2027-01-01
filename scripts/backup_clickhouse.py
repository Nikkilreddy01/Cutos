#!/usr/bin/env python3
"""
Create timestamped ClickHouse schema + data backup manifests for Cutos DR.

Uses HTTP API only (no external client binary required). Supports --dry-run
to preview backup targets and output paths without hitting a live cluster.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_TABLES = (
    "raw_logs",
    "security_events",
    "network_events",
    "ioc_cache",
    "hunter_model_health",
)


def _ch_query(ch_url: str, sql: str, user: str | None, password: str | None, timeout: int = 30) -> str:
    target = f"{ch_url.rstrip('/')}/?query={urllib.request.quote(sql, safe='')}"
    headers = {}
    if user:
        headers["X-ClickHouse-User"] = user
    if password:
        headers["X-ClickHouse-Key"] = password
    req = urllib.request.Request(target, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode("utf-8")


def run_backup(
    *,
    ch_url: str,
    database: str,
    tables: tuple[str, ...],
    output_dir: Path,
    dry_run: bool = True,
) -> dict:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_root = output_dir / stamp
    manifest = {
        "timestamp": stamp,
        "database": database,
        "tables": list(tables),
        "mode": "dry_run" if dry_run else "live",
        "files": [],
    }
    if dry_run:
        manifest["files"] = [f"{t}.schema.sql" for t in tables] + [f"{t}.jsonl" for t in tables]
        return manifest

    backup_root.mkdir(parents=True, exist_ok=True)
    user = os.getenv("CLICKHOUSE_USER")
    password = os.getenv("CLICKHOUSE_PASSWORD")

    for table in tables:
        schema_sql = _ch_query(ch_url, f"SHOW CREATE TABLE {database}.{table}", user, password)
        schema_file = backup_root / f"{table}.schema.sql"
        schema_file.write_text(schema_sql, encoding="utf-8")
        manifest["files"].append(schema_file.name)

        data_jsonl = _ch_query(
            ch_url,
            f"SELECT * FROM {database}.{table} FORMAT JSONEachRow",
            user,
            password,
        )
        data_file = backup_root / f"{table}.jsonl"
        data_file.write_text(data_jsonl, encoding="utf-8")
        manifest["files"].append(data_file.name)

    (backup_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Back up Cutos ClickHouse tables.")
    parser.add_argument("--ch-url", default=os.getenv("CH_URL", "http://clickhouse:8123"))
    parser.add_argument("--database", default=os.getenv("CLICKHOUSE_DB", "clif_logs"))
    parser.add_argument("--tables", nargs="+", default=list(DEFAULT_TABLES))
    parser.add_argument("--output-dir", type=Path, default=Path("backups"))
    parser.add_argument("--execute", action="store_true", help="Perform live HTTP export")
    args = parser.parse_args()

    manifest = run_backup(
        ch_url=args.ch_url,
        database=args.database,
        tables=tuple(args.tables),
        output_dir=args.output_dir,
        dry_run=not args.execute,
    )
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
