#!/usr/bin/env python3
"""
Backtest a Cutos Sigma rule against historical JSONL events before rollout.

Window rules require a local chDB snapshot with clif_logs tables.
If events include a boolean `is_attack` field, also computes precision/recall.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agents.hunter.sigma.aggregate import compile_aggregate, queries
from agents.hunter.sigma.compiler import compile_detection


def _event_matches(event: dict[str, Any], keywords: list[str], condition: str) -> bool:
    if not keywords:
        return False
    haystack = json.dumps(event, sort_keys=True).lower()
    hits = [kw.lower() in haystack for kw in keywords]
    return all(hits) if condition.lower() == "and" else any(hits)


def backtest_rule(rule_path: Path, events_path: Path, *, max_samples: int = 5, history=None, minutes=15) -> dict[str, Any]:
    if isinstance(rule_path, dict):
        rule = rule_path
        default_name = rule["id"]
    else:
        rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        default_name = rule_path.stem
    if not isinstance(rule, dict):
        raise ValueError(f"Invalid Sigma rule YAML: {rule_path}")

    detection = rule.get("detection") or {}
    keywords = [str(k) for k in (detection.get("keywords") or []) if str(k).strip()]
    condition = str(detection.get("condition") or "or").strip().lower()

    if "clickhouse" in detection:
        raise ValueError("Cannot backtest raw SQL")
    aggregate = compile_aggregate(detection) if "aggregate" in detection else None
    if aggregate and history is None:
        raise ValueError("Window rules require --history to avoid keyword-only metrics")
    node = None if aggregate or "keywords" in detection else compile_detection(detection)
    total = 0
    matched = 0
    tp = fp = fn = tn = 0
    has_labels = False
    samples: list[dict[str, Any]] = []

    with events_path.open(encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            event = json.loads(raw)
            if not isinstance(event, dict):
                raise ValueError("Each event must be a JSON object")
            label = event.pop("is_attack", None)
            if label is not None and type(label) is not bool:
                raise ValueError("is_attack must be boolean or null")
            total += 1
            if aggregate:
                if not event.get("timestamp"):
                    raise ValueError("Window replay requires event timestamps")
                window_hit = False
                for _, sql, params in queries([aggregate], event, "clif_logs", minutes):
                    window_hit = bool(int(str(history.query(sql, "TabSeparated", params=params))))
                hit = aggregate.combine(event, window_hit)
            else:
                hit = node.matches(event) if node else _event_matches(event, keywords, condition)
            if hit:
                matched += 1
                if len(samples) < max_samples:
                    samples.append(event)
            if label is not None:
                has_labels = True
                if hit and label:
                    tp += 1
                elif hit and not label:
                    fp += 1
                elif not hit and label:
                    fn += 1
                else:
                    tn += 1

    result: dict[str, Any] = {
        "rule_id": rule.get("id", default_name),
        "title": rule.get("title", default_name),
        "condition": condition,
        "keywords": keywords,
        "total_events": total,
        "matched_events": matched,
        "hit_rate": round((matched / total) if total else 0.0, 4),
        "samples": samples,
    }
    if has_labels:
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        result["metrics"] = {
            "labeled_events": tp + fp + fn + tn,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
        }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Backtest a Sigma rule against JSONL logs.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rule", type=Path)
    source.add_argument("--community-id", help="Backtest a reviewed SigmaHQ process rule")
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--history", type=Path, help="Existing local chDB snapshot directory")
    parser.add_argument("--minutes", type=int, default=15)
    args = parser.parse_args()
    if args.community_id:
        from agents.hunter.sigma.community import load_pack
        rule, = load_pack([args.community_id])
        report = backtest_rule(rule, args.events, max_samples=0)
        report.update(author=rule["author"], source=rule["source"])
        print(json.dumps(report, indent=2))
        return 0
    if args.history:
        if not args.history.is_dir():
            parser.error("--history must be an existing directory")
        from chdb.session import Session
        with Session(str(args.history)) as db:
            report = backtest_rule(args.rule, args.events, history=db, minutes=args.minutes)
    else:
        report = backtest_rule(args.rule, args.events)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
