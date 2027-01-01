#!/usr/bin/env python3
"""
Generate auditable GDPR / right-to-be-forgotten deletion plans for ClickHouse.

Defaults to --dry-run and strictly validates database, table, column, and
subject values to prevent SQL injection or accidental broad deletes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_ALLOWED_TABLES = ("raw_logs", "security_events", "network_events")
_ALLOWED_COLUMNS = ("username", "user_id", "email", "source_ip", "hostname")


def _validate_ident(name: str, label: str) -> str:
    if not _IDENT_RE.match(name):
        raise ValueError(f"Invalid {label} identifier: {name!r}")
    return name


def _escape_literal(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 256:
        raise ValueError("Subject value must be 1-256 non-empty characters")
    if any(ch in cleaned for ch in ("\x00", "\n", "\r", ";")):
        raise ValueError("Subject value contains forbidden control characters")
    return cleaned.replace("\\", "\\\\").replace("'", "\\'")


def build_purge_plan(
    *,
    database: str,
    column: str,
    subject_value: str,
    tables: tuple[str, ...] = _ALLOWED_TABLES,
    ticket_id: str = "",
) -> dict:
    db = _validate_ident(database, "database")
    if column not in _ALLOWED_COLUMNS:
        raise ValueError(f"Column {column!r} not in allowed purge columns: {_ALLOWED_COLUMNS}")
    escaped = _escape_literal(subject_value)

    statements = []
    for table in tables:
        if table not in _ALLOWED_TABLES:
            raise ValueError(f"Table {table!r} not in allowed purge tables: {_ALLOWED_TABLES}")
        statements.append(
            f"ALTER TABLE {db}.{table} DELETE WHERE {column} = '{escaped}';"
        )

    subject_hash = hashlib.sha256(subject_value.strip().encode("utf-8")).hexdigest()
    return {
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "ticket_id": ticket_id,
        "database": db,
        "column": column,
        "subject_sha256": subject_hash,
        "statements": statements,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build auditable GDPR purge plan.")
    parser.add_argument("--database", default="clif_logs")
    parser.add_argument("--column", required=True, choices=_ALLOWED_COLUMNS)
    parser.add_argument("--subject", required=True, help="Identifier value to purge")
    parser.add_argument("--ticket-id", default="")
    args = parser.parse_args()

    plan = build_purge_plan(
        database=args.database,
        column=args.column,
        subject_value=args.subject,
        ticket_id=args.ticket_id,
    )
    print(json.dumps(plan, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
