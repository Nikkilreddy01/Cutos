#!/usr/bin/env python3
"""Unified admin CLI for Cutos (status, rules, coverage, compliance, secrets, sizing, migrate)."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

COMMANDS: dict[str, list[str]] = {
    "validate-rules": [sys.executable, str(ROOT / "scripts" / "security" / "validate_sigma_rules.py")],
    "coverage": [sys.executable, str(ROOT / "scripts" / "security" / "mitre_coverage.py")],
    "compliance": [sys.executable, str(ROOT / "scripts" / "security" / "compliance_report.py")],
    "scan-secrets": [sys.executable, str(ROOT / "scripts" / "security" / "check_secrets.py")],
    "validate-dlq": [sys.executable, str(ROOT / "scripts" / "ops" / "validate_dlq_config.py")],
    "validate-connectors": [sys.executable, str(ROOT / "scripts" / "ops" / "validate_connectors.py")],
    "migrate-plan": [sys.executable, str(ROOT / "scripts" / "ops" / "migrate_clickhouse.py")],
    "sizing": [sys.executable, str(ROOT / "scripts" / "ops" / "sizing_estimator.py")],
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cutosctl", description="Cutos unified administration CLI")
    parser.add_argument("command", choices=sorted(COMMANDS.keys()))
    parser.add_argument("extra", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    cmd = COMMANDS[args.command] + args.extra
    return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
