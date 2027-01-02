"""Scheduled automated SOC summary report builder (Markdown, CSV, JSON).

Supports dry-run local artifact creation; live SMTP/Slack delivery remains NEEDS DEPLOYMENT
behind explicit HTTPS webhook configuration.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_report(
    metrics: dict[str, Any],
    top_rules: list[dict[str, Any]],
    fmt: str = "markdown",
    window_label: str = "Last 24 hours",
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "generated_at": generated_at,
        "window": window_label,
        "metrics": metrics,
        "top_rules": top_rules[:25],
    }

    if fmt == "json":
        return json.dumps(payload, indent=2) + "\n"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["rule_id", "alerts", "false_positives", "severity"])
        for row in top_rules[:100]:
            writer.writerow(
                [
                    _csv_safe(row.get("rule_id", "")),
                    _csv_safe(row.get("alerts", 0)),
                    _csv_safe(row.get("false_positives", 0)),
                    _csv_safe(row.get("severity", "unknown")),
                ]
            )
        return buf.getvalue()

    lines = [
        f"# Cutos Security Operations Report ({window_label})",
        "",
        f"Generated: `{generated_at}`",
        "",
        "## Summary Metrics",
        "",
        f"- Total events ingested: **{metrics.get('events_ingested', 0)}**",
        f"- Security alerts: **{metrics.get('security_alerts', 0)}**",
        f"- Confirmed true positives: **{metrics.get('true_positives', 0)}**",
        f"- Open cases: **{metrics.get('open_cases', 0)}**",
        "",
        "## Top Triggering Rules",
        "",
        "| Rule ID | Alerts | False Positives | Severity |",
        "|---|---:|---:|---|",
    ]
    for row in top_rules[:25]:
        lines.append(
            f"| `{row.get('rule_id', '')}` | {row.get('alerts', 0)} | {row.get('false_positives', 0)} | {row.get('severity', 'unknown')} |"
        )
    if not top_rules:
        lines.append("| *(none)* | 0 | 0 | — |")
    lines.append("")
    return "\n".join(lines)
