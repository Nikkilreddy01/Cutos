#!/usr/bin/env python3
"""
Validate Sigma detection rules under agents/hunter/sigma/rules/.

Checks required metadata fields, unique rule IDs, allowed severities,
valid MITRE ATT&CK technique tags, and validated selection or aggregate definitions.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

import yaml
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agents.hunter.sigma.aggregate import compile_aggregate
from agents.hunter.sigma.compiler import compile_detection

VALID_SEVERITIES = {"low", "medium", "high", "critical", "informational"}
TECHNIQUE_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)
REQUIRED_FIELDS = ("title", "id", "status", "severity", "tags", "detection")


def validate_rules(rules_dir: Path) -> list[str]:
    """Return a list of validation error messages (empty when all rules pass)."""
    if not rules_dir.exists():
        return [f"Rules directory not found: {rules_dir}"]

    errors: list[str] = []
    seen_ids: dict[str, Path] = {}
    rule_files = sorted(
        p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    if not rule_files:
        return [f"No Sigma YAML files found under {rules_dir}"]

    for path in rule_files:
        try:
            doc: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: failed to parse YAML ({exc})")
            continue

        if not isinstance(doc, dict):
            errors.append(f"{path}: expected YAML mapping at root")
            continue

        for field in REQUIRED_FIELDS:
            if field not in doc or not doc[field]:
                errors.append(f"{path}: missing required field '{field}'")

        rule_id = str(doc.get("id", "")).strip()
        if rule_id:
            if rule_id in seen_ids:
                errors.append(f"{path}: duplicate rule id '{rule_id}' (also in {seen_ids[rule_id]})")
            else:
                seen_ids[rule_id] = path

        severity = str(doc.get("severity", "")).lower().strip()
        if severity and severity not in VALID_SEVERITIES:
            errors.append(f"{path}: invalid severity '{severity}'")

        tags = doc.get("tags")
        if isinstance(tags, list):
            has_technique = any(isinstance(t, str) and TECHNIQUE_TAG_RE.match(t.strip()) for t in tags)
            if not has_technique:
                errors.append(f"{path}: missing ATT&CK technique tag (attack.tXXXX)")
        elif "tags" in doc:
            errors.append(f"{path}: 'tags' must be a list")

        detection = doc.get("detection")
        if isinstance(detection, dict):
            try:
                if "aggregate" in detection:
                    compile_aggregate(detection)
                elif "clickhouse" in detection:
                    raise ValueError("Raw SQL is unsupported")
                else:
                    compile_detection(detection)
            except ValueError as exc:
                errors.append(f"{path}: {exc}")
        elif "detection" in doc:
            errors.append(f"{path}: 'detection' must be a mapping")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Sigma rules.")
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("agents/hunter/sigma/rules"),
    )
    args = parser.parse_args()

    errors = validate_rules(args.rules_dir)
    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        return 1

    count = sum(
        1 for p in args.rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    print(f"OK: validated {count} Sigma rules with no errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
