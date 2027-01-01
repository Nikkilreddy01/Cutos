#!/usr/bin/env python3
"""
Map Cutos Sigma detection rules to major compliance frameworks.

Supports SOC 2, ISO 27001:2022, PCI-DSS 4.0, and NIST 800-53 Rev 5 using
the ATT&CK tactics extracted by ``scripts/security/mitre_coverage.py``.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "security"))

import mitre_coverage  # noqa: E402

TACTIC_CONTROLS: dict[str, dict[str, list[str]]] = {
    "reconnaissance": {
        "soc2": ["CC6.6", "CC7.2"],
        "iso27001": ["A.8.20", "A.8.16"],
        "pci_dss": ["10.4", "11.4"],
        "nist_800_53": ["SI-4", "CA-7"],
    },
    "resource_development": {
        "soc2": ["CC7.2"],
        "iso27001": ["A.5.7", "A.8.16"],
        "pci_dss": ["10.4"],
        "nist_800_53": ["PM-16", "SI-4"],
    },
    "initial_access": {
        "soc2": ["CC6.1", "CC6.6", "CC7.2"],
        "iso27001": ["A.8.5", "A.8.20", "A.8.16"],
        "pci_dss": ["8.3", "10.2", "11.4"],
        "nist_800_53": ["AC-7", "IA-2", "SI-4"],
    },
    "execution": {
        "soc2": ["CC6.8", "CC7.2"],
        "iso27001": ["A.8.7", "A.8.16"],
        "pci_dss": ["5.2", "10.2"],
        "nist_800_53": ["SI-3", "SI-4"],
    },
    "persistence": {
        "soc2": ["CC7.2", "CC8.1"],
        "iso27001": ["A.8.9", "A.8.16"],
        "pci_dss": ["10.2", "11.5"],
        "nist_800_53": ["CM-3", "SI-7"],
    },
    "privilege_escalation": {
        "soc2": ["CC6.1", "CC6.3", "CC7.2"],
        "iso27001": ["A.8.2", "A.8.16"],
        "pci_dss": ["7.2", "10.2.2"],
        "nist_800_53": ["AC-6", "AU-2"],
    },
    "defense_evasion": {
        "soc2": ["CC7.1", "CC7.2", "CC7.3"],
        "iso27001": ["A.8.15", "A.8.16"],
        "pci_dss": ["10.3", "10.7"],
        "nist_800_53": ["AU-9", "SI-4"],
    },
    "credential_access": {
        "soc2": ["CC6.1", "CC7.2"],
        "iso27001": ["A.8.5", "A.8.16"],
        "pci_dss": ["8.3", "10.2.4"],
        "nist_800_53": ["AC-7", "IA-5", "SI-4"],
    },
    "discovery": {
        "soc2": ["CC7.2"],
        "iso27001": ["A.8.16", "A.8.20"],
        "pci_dss": ["10.4", "11.4"],
        "nist_800_53": ["SI-4"],
    },
    "lateral_movement": {
        "soc2": ["CC6.6", "CC7.2"],
        "iso27001": ["A.8.22", "A.8.16"],
        "pci_dss": ["1.3", "10.2"],
        "nist_800_53": ["SC-7", "SI-4"],
    },
    "collection": {
        "soc2": ["CC6.7", "CC7.2"],
        "iso27001": ["A.8.12", "A.8.16"],
        "pci_dss": ["3.4", "10.2"],
        "nist_800_53": ["SI-4", "SC-28"],
    },
    "command_and_control": {
        "soc2": ["CC6.6", "CC7.2"],
        "iso27001": ["A.8.20", "A.8.23"],
        "pci_dss": ["1.3", "10.4"],
        "nist_800_53": ["SC-7", "SI-4"],
    },
    "exfiltration": {
        "soc2": ["CC6.7", "CC7.2", "CC7.3"],
        "iso27001": ["A.8.12", "A.8.16"],
        "pci_dss": ["3.4", "10.4"],
        "nist_800_53": ["SC-7", "SI-4", "IR-4"],
    },
    "impact": {
        "soc2": ["A1.2", "CC7.3"],
        "iso27001": ["A.8.14", "A.5.30"],
        "pci_dss": ["12.10"],
        "nist_800_53": ["CP-10", "IR-4", "SC-5"],
    },
}

FRAMEWORKS = ("soc2", "iso27001", "pci_dss", "nist_800_53")


def build_compliance_report(rules_dir: Path) -> dict[str, Any]:
    """Generate compliance control coverage across all Sigma rules."""
    coverage = mitre_coverage.build_coverage_report(rules_dir)
    controls: dict[str, dict[str, set[str]]] = {
        fw: defaultdict(set) for fw in FRAMEWORKS
    }

    for tactic, rule_list in coverage["tactics"].items():
        mapping = TACTIC_CONTROLS.get(tactic)
        if not mapping:
            continue
        rule_ids = {r["id"] for r in rule_list}
        for fw in FRAMEWORKS:
            for control_id in mapping.get(fw, []):
                controls[fw][control_id].update(rule_ids)

    formatted_frameworks: dict[str, dict[str, Any]] = {}
    for fw in FRAMEWORKS:
        entries = {
            ctrl: sorted(rule_ids)
            for ctrl, rule_ids in sorted(controls[fw].items())
        }
        formatted_frameworks[fw] = {
            "controls_covered": len(entries),
            "controls": entries,
        }

    return {
        "rules_dir": coverage["rules_dir"],
        "total_rules": coverage["total_rules"],
        "tactics_covered": coverage["tactic_coverage"]["covered_count"],
        "frameworks": formatted_frameworks,
    }


def _format_text(report: dict[str, Any]) -> str:
    lines = [
        "Cutos Compliance Control Coverage Report",
        "=" * 40,
        f"Total rules     : {report['total_rules']}",
        f"Tactics covered : {report['tactics_covered']}",
        "",
    ]
    for fw, data in report["frameworks"].items():
        lines.append(f"{fw.upper()} ({data['controls_covered']} controls):")
        for ctrl, rids in data["controls"].items():
            lines.append(f"  - {ctrl}: {len(rids)} rule(s)")
        lines.append("")
    return "\n".join(lines).rstrip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Map Cutos detections to compliance controls.")
    parser.add_argument("--rules-dir", type=Path, default=Path("agents/hunter/sigma/rules"))
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    report = build_compliance_report(args.rules_dir)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2) if args.json else _format_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
