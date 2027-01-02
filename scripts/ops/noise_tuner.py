"""Rule noise-score tracker and safe auto-mute override suggestion generator.

Computes a bounded 0-100 noise score per Sigma rule from alert volume and analyst FP rate,
and emits a candidate YAML override snippet for human PR review (never auto-edits rules).
"""
from __future__ import annotations

import math
from typing import Any

import yaml


def compute_noise_scores(
    rows: list[dict[str, Any]],
    fp_threshold: float = 0.70,
    min_alerts_per_day: float = 5.0,
) -> list[dict[str, Any]]:
    scored: list[dict[str, Any]] = []
    for row in rows:
        rule_id = str(row.get("rule_id", "")).strip()
        if not rule_id:
            continue
        alerts_per_day = max(0.0, float(row.get("alerts_per_day", 0.0)))
        reviewed = max(0, int(row.get("reviewed", 0)))
        fp = max(0, min(reviewed, int(row.get("false_positives", 0))))
        fp_rate = (fp / reviewed) if reviewed > 0 else 0.0

        volume_component = min(40.0, math.log1p(alerts_per_day) * 10.0)
        fp_component = fp_rate * 60.0
        noise_score = round(min(100.0, volume_component + fp_component), 1)
        suggest_mute = alerts_per_day >= min_alerts_per_day and reviewed >= 5 and fp_rate >= fp_threshold

        scored.append(
            {
                "rule_id": rule_id,
                "alerts_per_day": round(alerts_per_day, 2),
                "reviewed": reviewed,
                "false_positives": fp,
                "fp_rate": round(fp_rate, 4),
                "noise_score": noise_score,
                "suggest_override": suggest_mute,
                "suggested_action": "shadow_or_mute_review" if suggest_mute else "keep",
            }
        )
    scored.sort(key=lambda r: (-r["noise_score"], r["rule_id"]))
    return scored


def render_override_suggestion_yaml(scored_rows: list[dict[str, Any]]) -> str:
    """Emit a reviewable local-override YAML diff for noisy rules."""
    candidates = [
        {
            "rule_id": row["rule_id"],
            "enabled": True,
            "mode": "shadow",
            "reason": f"noise_score={row['noise_score']}, fp_rate={row['fp_rate']}, alerts_per_day={row['alerts_per_day']}",
        }
        for row in scored_rows
        if row.get("suggest_override")
    ]
    return yaml.safe_dump({"proposed_overrides": candidates}, sort_keys=False)
