#!/usr/bin/env python3
"""
Versioned, idempotent ClickHouse SQL migration runner for Cutos.

Defaults to --dry-run and computes SHA-256 digests so applied migrations can
never silently drift across deployments.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import urllib.request
from pathlib import Path
from typing import Any


def discover_migrations(migrations_dir: Path) -> list[dict[str, Any]]:
    if not migrations_dir.exists():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(p for p in migrations_dir.iterdir() if p.is_file() and p.suffix == ".sql"):
        if path.name == "schema.sql":
            continue
        raw = path.read_bytes()
        items.append(
            {
                "version": path.stem,
                "path": path.as_posix(),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw),
            }
        )
    return items


def plan_migrations(
    migrations_dir: Path,
    applied: dict[str, str],
) -> dict[str, Any]:
    discovered = discover_migrations(migrations_dir)
    pending: list[dict[str, Any]] = []
    drifted: list[str] = []
    for item in discovered:
        prev_hash = applied.get(item["version"])
        if prev_hash is None:
            pending.append(item)
        elif prev_hash != item["sha256"]:
            drifted.append(item["version"])
    return {"discovered": len(discovered), "pending": pending, "drifted": drifted}


def _ch_exec(ch_url: str, sql: str, user: str | None, password: str | None) -> str:
    headers = {"Content-Type": "text/plain"}
    if user:
        headers["X-ClickHouse-User"] = user
    if password:
        headers["X-ClickHouse-Key"] = password
    req = urllib.request.Request(ch_url.rstrip("/") + "/", data=sql.encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return resp.read().decode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run versioned ClickHouse migrations.")
    parser.add_argument("--migrations-dir", type=Path, default=Path("clickhouse"))
    parser.add_argument("--database", default=os.getenv("CLICKHOUSE_DB", "clif_logs"))
    parser.add_argument("--ch-url", default=os.getenv("CH_URL", "http://clickhouse:8123"))
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()

    if not args.execute:
        print(json.dumps(plan_migrations(args.migrations_dir, {}), indent=2))
        return 0

    user = os.getenv("CLICKHOUSE_USER")
    password = os.getenv("CLICKHOUSE_PASSWORD")
    _ch_exec(
        args.ch_url,
        f"CREATE TABLE IF NOT EXISTS {args.database}.cutos_schema_migrations "
        "(version String, sha256 String, applied_at DateTime DEFAULT now()) "
        "ENGINE = ReplacingMergeTree ORDER BY version",
        user,
        password,
    )
    rows_raw = _ch_exec(
        args.ch_url,
        f"SELECT version, sha256 FROM {args.database}.cutos_schema_migrations FINAL FORMAT JSONEachRow",
        user,
        password,
    )
    applied = {}
    for line in rows_raw.splitlines():
        if line.strip():
            row = json.loads(line)
            applied[row["version"]] = row["sha256"]

    plan = plan_migrations(args.migrations_dir, applied)
    if plan["drifted"]:
        raise RuntimeError(f"Applied migrations drifted on disk: {plan['drifted']}")
    for item in plan["pending"]:
        sql = Path(item["path"]).read_text(encoding="utf-8")
        _ch_exec(args.ch_url, sql, user, password)
        _ch_exec(
            args.ch_url,
            f"INSERT INTO {args.database}.cutos_schema_migrations (version, sha256) "
            f"VALUES ('{item['version']}', '{item['sha256']}')",
            user,
            password,
        )
    print(json.dumps({"applied_now": [i["version"] for i in plan["pending"]]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
