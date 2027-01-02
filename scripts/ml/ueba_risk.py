#!/usr/bin/env python3
"""
Rolling entity risk scorer (UEBA) with exponential time decay, distinct-tactic
corroboration bonus, and a cold-start warmup gate.
"""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

SEVERITY_WEIGHTS = {
    "informational": 2.0,
    "low": 5.0,
    "medium": 15.0,
    "high": 35.0,
    "critical": 60.0,
}


def _parse_ts(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    normalized = str(value).strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def compute_entity_risk(
    events: list[dict[str, Any]],
    *,
    entity_key: str = "hostname",
    now: datetime | None = None,
    half_life_hours: float = 24.0,
    alert_threshold: float = 100.0,
    min_events_for_alert: int = 3,
) -> list[dict[str, Any]]:
    """Aggregate decaying risk scores per host/user and flag entities crossing threshold."""
    if half_life_hours <= 0:
        raise ValueError("half_life_hours must be > 0")
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    decay_lambda = math.log(2.0) / half_life_hours

    buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"raw_score": 0.0, "event_count": 0, "tactics": set(), "rules": set()}
    )
    for ev in events:
        entity = str(ev.get(entity_key) or "").strip()
        if not entity:
            continue
        severity = str(ev.get("severity") or "low").lower()
        base = SEVERITY_WEIGHTS.get(severity, 5.0)
        ts = _parse_ts(ev["timestamp"]) if "timestamp" in ev else ref_now
        age_hours = max(0.0, (ref_now - ts).total_seconds() / 3600.0)
        decayed = base * math.exp(-decay_lambda * age_hours)
        b = buckets[entity]
        b["raw_score"] += decayed
        b["event_count"] += 1
        if ev.get("tactic"):
            b["tactics"].add(str(ev["tactic"]))
        if ev.get("rule_id"):
            b["rules"].add(str(ev["rule_id"]))

    ranked: list[dict[str, Any]] = []
    for entity, b in buckets.items():
        distinct_tactics = len(b["tactics"])
        # Bonus encourages alerting on multi-stage sequences rather than repeated single noise.
        tactic_bonus = 1.0 + 0.15 * max(0, distinct_tactics - 1)
        score = round(b["raw_score"] * tactic_bonus, 2)
        warmed_up = b["event_count"] >= min_events_for_alert
        ranked.append(
            {
                "entity": entity,
                "entity_key": entity_key,
                "risk_score": score,
                "event_count": b["event_count"],
                "distinct_tactics": distinct_tactics,
                "unique_rules": len(b["rules"]),
                "status": "alert" if (warmed_up and score >= alert_threshold) else ("warming_up" if not warmed_up else "normal"),
            }
        )

    return sorted(ranked, key=lambda r: (-r["risk_score"], r["entity"]))
