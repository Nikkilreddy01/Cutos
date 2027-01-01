#!/usr/bin/env python3
"""Validate Redpanda dead-letter queue topic specifications."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def validate_dlq_config(path: Path) -> list[str]:
    """Return validation error messages for a DLQ config JSON file."""
    if not path.exists():
        return [f"DLQ config not found: {path}"]
    try:
        doc: Any = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"Invalid JSON in {path}: {exc}"]

    errors: list[str] = []
    topics = doc.get("topics") if isinstance(doc, dict) else None
    if not isinstance(topics, list) or not topics:
        return ["'topics' must be a non-empty list"]

    seen: set[str] = set()
    for idx, topic in enumerate(topics):
        if not isinstance(topic, dict):
            errors.append(f"topics[{idx}]: must be an object")
            continue
        name = str(topic.get("name", "")).strip()
        source = str(topic.get("source_topic", "")).strip()
        if not name or not name.endswith("-dlq"):
            errors.append(f"topics[{idx}]: name '{name}' must end with '-dlq'")
        if name in seen:
            errors.append(f"topics[{idx}]: duplicate topic name '{name}'")
        seen.add(name)
        if not source:
            errors.append(f"topics[{idx}]: missing 'source_topic'")
        partitions = topic.get("partitions")
        if not isinstance(partitions, int) or partitions < 1:
            errors.append(f"topics[{idx}]: 'partitions' must be >= 1")
        rf = topic.get("replication_factor")
        if not isinstance(rf, int) or rf < 1:
            errors.append(f"topics[{idx}]: 'replication_factor' must be >= 1")
        retention = topic.get("retention_ms")
        if not isinstance(retention, int) or retention < 60_000:
            errors.append(f"topics[{idx}]: 'retention_ms' must be >= 60000")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Redpanda DLQ topic specs.")
    parser.add_argument("--config", type=Path, default=Path("redpanda/dlq_topics.json"))
    args = parser.parse_args()

    errors = validate_dlq_config(args.config)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1
    print(f"OK: validated {args.config}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
