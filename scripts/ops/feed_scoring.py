"""Threat-intelligence feed true-positive yield auto-scoring.

Evaluates each indicator feed by precision (TP / (TP + FP)), reviewed volume, and staleness,
then recommends keep / tune / disable actions without modifying active feeds automatically.
"""
from __future__ import annotations

from typing import Any


def score_feeds(
    feed_stats: list[dict[str, Any]],
    max_staleness_hours: float = 48.0,
    min_reviews_for_action: int = 10,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for row in feed_stats:
        feed_id = str(row.get("feed_id", "")).strip()
        if not feed_id:
            continue
        tp = max(0, int(row.get("true_positives", 0)))
        fp = max(0, int(row.get("false_positives", 0)))
        hits = max(tp + fp, int(row.get("total_hits", 0)))
        age_hours = max(0.0, float(row.get("hours_since_update", 0.0)))
        reviewed = tp + fp
        precision = (tp / reviewed) if reviewed > 0 else None

        if age_hours > max_staleness_hours:
            recommendation = "check_feed_poller"
        elif reviewed < min_reviews_for_action:
            recommendation = "insufficient_samples"
        elif precision is not None and precision < 0.20:
            recommendation = "disable_or_raise_confidence"
        elif precision is not None and precision < 0.60:
            recommendation = "tune_indicator_ttl"
        else:
            recommendation = "keep"

        yield_score = round((precision if precision is not None else 0.5) * (0.5 if age_hours > max_staleness_hours else 1.0) * 100.0, 1)
        results.append(
            {
                "feed_id": feed_id,
                "total_hits": hits,
                "reviewed": reviewed,
                "true_positives": tp,
                "false_positives": fp,
                "precision": round(precision, 4) if precision is not None else None,
                "hours_since_update": round(age_hours, 1),
                "yield_score": yield_score,
                "recommendation": recommendation,
            }
        )
    results.sort(key=lambda r: (-r["yield_score"], r["feed_id"]))
    return results
