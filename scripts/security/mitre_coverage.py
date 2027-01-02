#!/usr/bin/env python3
"""
Analyze MITRE ATT&CK coverage across Cutos Sigma detection rules.

Uses only the Python standard library so it can run anywhere (CI, local dev,
or minimal agent containers) without extra dependencies.

Usage:
    python3 scripts/security/mitre_coverage.py
    python3 scripts/security/mitre_coverage.py --json
    python3 scripts/security/mitre_coverage.py --rules-dir agents/hunter/sigma/rules --output coverage.json
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

# Core enterprise ATT&CK tactics tracked for high-level coverage reporting.
CORE_TACTICS: tuple[str, ...] = (
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
)

_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_KV_RE = re.compile(r"^([A-Za-z0-9_-]+):\s*(.*)$")
_LIST_ITEM_RE = re.compile(r"^\s*-\s*(.+?)\s*$")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1].strip()
    return value


def parse_sigma_rule(path: Path) -> dict[str, Any]:
    """Extract metadata and ATT&CK tags from a Sigma YAML rule file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    rule: dict[str, Any] = {
        "id": path.stem,
        "title": path.stem,
        "status": "unknown",
        "severity": "unknown",
        "category": path.parent.name,
        "path": path.as_posix(),
        "tags": [],
        "techniques": [],
        "tactics": [],
    }

    in_tags = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw_line.startswith((" ", "\t")):
            in_tags = False
            match = _KV_RE.match(stripped)
            if not match:
                continue
            key, val = match.group(1).lower(), _strip_quotes(match.group(2))
            if key in ("id", "title", "status", "severity", "category") and val:
                rule[key] = val
            elif key == "tags":
                # ATT&CK tags are simple scalars in both block and flow lists.
                inline = re.fullmatch(r"\[(.*?)\]\s*(?:#.*)?", val)
                if inline:
                    rule["tags"].extend(
                        _strip_quotes(tag).lower()
                        for tag in inline.group(1).split(",") if tag.strip()
                    )
                else:
                    in_tags = True
            elif key == "detection":
                break
            continue

        if in_tags:
            item_match = _LIST_ITEM_RE.match(raw_line)
            if not item_match:
                continue
            tag = _strip_quotes(item_match.group(1)).lower()
            rule["tags"].append(tag)

    for tag in rule["tags"]:
        tech_match = _TECHNIQUE_RE.match(tag)
        if tech_match:
            tech = tech_match.group(1).upper()
            if tech not in rule["techniques"]:
                rule["techniques"].append(tech)
        elif tag.startswith("attack."):
            tactic = tag[len("attack.") :].replace("-", "_")
            if tactic not in rule["tactics"]:
                rule["tactics"].append(tactic)

    return rule


def build_coverage_report(rules_dir: Path) -> dict[str, Any]:
    """Scan all Sigma YAML files under rules_dir and compute coverage metrics."""
    if not rules_dir.exists():
        raise FileNotFoundError(f"Sigma rules directory not found: {rules_dir}")

    rule_files = sorted(
        p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    rules = [parse_sigma_rule(p) for p in rule_files]

    by_technique: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_tactic: dict[str, list[dict[str, str]]] = defaultdict(list)
    by_severity: dict[str, int] = defaultdict(int)
    by_category: dict[str, int] = defaultdict(int)

    for rule in rules:
        summary = {
            "id": rule["id"],
            "title": rule["title"],
            "severity": rule["severity"],
            "category": rule["category"],
            "path": rule["path"],
        }
        by_severity[rule["severity"]] += 1
        by_category[rule["category"]] += 1
        for tech in rule["techniques"]:
            by_technique[tech].append(summary)
        for tactic in rule["tactics"]:
            by_tactic[tactic].append(summary)

    covered_tactics = sorted(t for t in CORE_TACTICS if t in by_tactic)
    uncovered_tactics = [t for t in CORE_TACTICS if t not in by_tactic]
    coverage_pct = (
        round((len(covered_tactics) / len(CORE_TACTICS)) * 100.0, 1)
        if CORE_TACTICS
        else 0.0
    )

    return {
        "rules_dir": rules_dir.as_posix(),
        "total_rules": len(rules),
        "total_techniques": len(by_technique),
        "tactic_coverage": {
            "covered": covered_tactics,
            "uncovered": uncovered_tactics,
            "covered_count": len(covered_tactics),
            "total_core_tactics": len(CORE_TACTICS),
            "coverage_percent": coverage_pct,
        },
        "by_severity": dict(sorted(by_severity.items())),
        "by_category": dict(sorted(by_category.items())),
        "techniques": dict(sorted(by_technique.items())),
        "tactics": dict(sorted(by_tactic.items())),
    }


def _format_text_report(report: dict[str, Any]) -> str:
    tc = report["tactic_coverage"]
    lines = [
        "Cutos MITRE ATT&CK Coverage Report",
        "=" * 34,
        f"Rules directory : {report['rules_dir']}",
        f"Total rules     : {report['total_rules']}",
        f"Techniques      : {report['total_techniques']}",
        f"Core tactics    : {tc['covered_count']}/{tc['total_core_tactics']} ({tc['coverage_percent']}%)",
        "",
        "By Severity:",
    ]
    for sev, count in report["by_severity"].items():
        lines.append(f"  - {sev}: {count}")

    lines.append("")
    lines.append("Covered Techniques:")
    for tech, rules in report["techniques"].items():
        lines.append(f"  - {tech}: {len(rules)} rule(s)")

    lines.append("")
    lines.append("Uncovered Core Tactics:")
    if tc["uncovered"]:
        for tactic in tc["uncovered"]:
            lines.append(f"  - {tactic}")
    else:
        lines.append("  (none)")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute MITRE ATT&CK coverage from Sigma rules.")
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("agents/hunter/sigma/rules"),
        help="Path to Sigma rules directory (default: agents/hunter/sigma/rules)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output to stdout")
    parser.add_argument("--output", type=Path, help="Optional file path to write JSON report")
    args = parser.parse_args()

    report = build_coverage_report(args.rules_dir)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
