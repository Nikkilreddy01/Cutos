"""Per-stream independent ClickHouse retention & selective day-partition restore planner."""
from __future__ import annotations

import re
from datetime import date
from typing import Any

SAFE_STREAM_RE = re.compile(r"^[a-z0-9_]{1,64}$")
ALLOWED_TABLES = {"raw_logs", "security_events", "process_events", "network_events"}


def build_stream_ttl_sql(table: str, stream_policies: list[dict[str, Any]]) -> str:
    """Emit ClickHouse conditional TTL DDL giving each log stream independent retention."""
    if table not in ALLOWED_TABLES:
        raise ValueError(f"unsupported table: {table}")
    if not stream_policies:
        raise ValueError("at least one stream policy required")
    clauses: list[str] = []
    for pol in stream_policies:
        stream = str(pol.get("source", "")).strip()
        days = int(pol.get("retention_days", 0))
        if not SAFE_STREAM_RE.fullmatch(stream):
            raise ValueError(f"invalid stream source name: {stream!r}")
        if not 1 <= days <= 3650:
            raise ValueError(f"retention_days out of bounds for {stream}: {days}")
        clauses.append(f"timestamp + INTERVAL {days} DAY DELETE WHERE source = '{stream}'")
    return f"ALTER TABLE clif_logs.{table} MODIFY TTL " + ", ".join(clauses) + ";"


def plan_selective_day_restore(bucket: str, table: str, target_day: str) -> dict[str, Any]:
    """Plan a dry-run S3/MinIO selective partition restore for a single UTC day."""
    if table not in ALLOWED_TABLES:
        raise ValueError(f"unsupported table: {table}")
    parsed = date.fromisoformat(target_day)
    partition = parsed.strftime("%Y%m%d")
    prefix = f"s3://{bucket.strip('/')}/clickhouse-backups/{table}/{partition}/"
    return {
        "table": table,
        "partition": partition,
        "source_prefix": prefix,
        "restore_sql": f"RESTORE TABLE clif_logs.{table} PARTITION '{partition}' FROM S3('{prefix}');",
        "dry_run": True,
    }
