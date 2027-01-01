#!/usr/bin/env python3
"""Validate cloud/SaaS/EDR connector definitions in connectors/catalog.json."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = ("id", "name", "category", "target_topic", "format", "auth_method", "default_tactics")
VALID_CATEGORIES = {"cloud", "network", "identity", "saas", "edr"}


def validate_catalog(path: Path) -> list[str]:
    if not path.exists():
        return [f"Connector catalog not found: {path}"]
    try:
        doc: Any = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"Invalid JSON in {path}: {exc}"]

    connectors = doc.get("connectors") if isinstance(doc, dict) else None
    if not isinstance(connectors, list) or not connectors:
        return ["'connectors' must be a non-empty list"]

    errors: list[str] = []
    seen_ids: set[str] = set()
    for idx, conn in enumerate(connectors):
        if not isinstance(conn, dict):
            errors.append(f"connectors[{idx}]: must be an object")
            continue
        for field in REQUIRED_FIELDS:
            if not conn.get(field):
                errors.append(f"connectors[{idx}]: missing '{field}'")
        cid = str(conn.get("id", "")).strip()
        if cid in seen_ids:
            errors.append(f"connectors[{idx}]: duplicate id '{cid}'")
        seen_ids.add(cid)
        cat = str(conn.get("category", "")).strip()
        if cat and cat not in VALID_CATEGORIES:
            errors.append(f"connectors[{idx}]: invalid category '{cat}'")
        tactics = conn.get("default_tactics")
        if not isinstance(tactics, list) or not tactics:
            errors.append(f"connectors[{idx}]: 'default_tactics' must be a non-empty list")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate connector catalog JSON.")
    parser.add_argument("--catalog", type=Path, default=Path("connectors/catalog.json"))
    args = parser.parse_args()

    errors = validate_catalog(args.catalog)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1
    print(f"OK: validated {args.catalog}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
