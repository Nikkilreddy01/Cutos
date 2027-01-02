"""Evaluate validated event selections and grouped ClickHouse window aggregates."""
from __future__ import annotations

import logging
import os
from .community import load_pack
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .aggregate import compile_aggregate, queries

from config import (
    CLICKHOUSE_DATABASE,
    INVESTIGATION_WINDOW_MIN,
    SIGMA_RULES_DIR,
)
from models import SigmaHit
from .compiler import compile_detection, evaluate_batch

log = logging.getLogger(__name__)

_SEVERITY_MAP: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class SigmaEngine:
    """
    Loads all YAML rules from SIGMA_RULES_DIR (recursively) once at startup,
    compiles them to SQL where applicable, and evaluates each rule against
    a supplied TriageResult payload dict.
    """

    def __init__(self, rules_dir: Optional[Path] = None) -> None:
        self._rules_dir = rules_dir or SIGMA_RULES_DIR
        self._snapshot = ((), "")
        self._load_rules()

    # ------------------------------------------------------------------
    # Startup
    # ------------------------------------------------------------------

    def _load_rules(self) -> None:
        """Walk rules_dir recursively and load every .yml / .yaml file."""
        rules = []
        digest = hashlib.sha256()
        loaded = 0
        errors = 0
        if not self._rules_dir.exists():
            log.warning("Sigma rules dir not found: %s", self._rules_dir)
            return

        for path in sorted(self._rules_dir.rglob("*.y*ml")):
            try:
                raw = path.read_bytes()
                rule = yaml.safe_load(raw.decode("utf-8"))
                if self._validate_rule(rule, path):
                    if "aggregate" in rule["detection"]:
                        rule["_aggregate"] = compile_aggregate(rule["detection"])
                    elif "clickhouse" in rule["detection"]:
                        raise ValueError("Raw SQL rules are unsupported")
                    else:
                        rule["_ast"] = compile_detection(rule["detection"])
                    rules.append(rule)
                    digest.update(hashlib.sha256(raw).digest())
                    loaded += 1
            except Exception as exc:  # noqa: BLE001
                log.error("Failed to load sigma rule %s: %s", path, exc)
                errors += 1

        ids = os.getenv("CUTOS_SIGMA_IDS", "").split(",")
        for rule in load_pack(i.strip() for i in ids if i.strip()):
            rules.append(rule)
            digest.update(hashlib.sha256(rule["_source"].encode()).digest())
            loaded += 1

        # Swap a complete immutable sequence and its identity together for in-flight readers.
        if rules and not (errors and self._snapshot[0]):
            self._snapshot = (tuple(rules), digest.hexdigest())
        log.info(
            "SigmaEngine: loaded %d rules from %s (%d errors)",
            loaded,
            self._rules_dir,
            errors,
        )

    def _validate_rule(self, rule: Any, path: Path) -> bool:
        """Return True if mandatory fields are present."""
        required = ("title", "id", "severity", "detection")
        if not isinstance(rule, dict):
            log.warning("Skipping non-dict rule at %s", path)
            return False
        for field in required:
            if field not in rule:
                log.warning("Rule %s missing field '%s', skipping", path, field)
                return False
        if rule.get("severity", "").lower() not in _SEVERITY_MAP:
            log.warning("Rule %s has unknown severity '%s', skipping", path, rule.get("severity"))
            return False
        return True

    # ------------------------------------------------------------------
    # Fast-path detection
    # ------------------------------------------------------------------

    def should_fast_path(self, hits: List[SigmaHit]) -> bool:
        """
        Return True if any hit with severity >= 3 (high/critical) warrants
        immediate escalation without waiting for ML scoring.
        """
        return any(h.severity >= 3 for h in hits)

    # ------------------------------------------------------------------
    # Rule evaluation
    # ------------------------------------------------------------------

    def evaluate(
        self,
        triage_payload: Dict[str, Any],
        ch_client: Optional[Any] = None,
    ) -> Tuple[List[SigmaHit], int, int]:
        """
        Evaluate all loaded rules against *triage_payload*.

        Returns:
            hits       – list of SigmaHit for matching rules
            hit_count  – len(hits)
            max_sev    – highest severity integer (0 if no hits)
        """
        return self.evaluate_versioned(triage_payload, ch_client)[0]

    def evaluate_versioned(self, triage_payload, ch_client=None):
        rules, version = self._snapshot
        hits: List[SigmaHit] = []

        structured = [r for r in rules if "_ast" in r and not r.get("_community")]
        nodes = [r["_ast"] for r in structured]
        results = None
        if nodes and ch_client is not None:
            try:
                results = evaluate_batch(nodes, triage_payload, ch_client)
            except Exception:
                log.warning("Sigma batch unavailable, evaluating locally with RE2")
        if results is None:
            results = [node.matches(triage_payload) for node in nodes]
        matches = dict(zip((r["id"] for r in structured), results))
        process = triage_payload.get("sysmon_process")
        for rule in rules:
            if rule.get("_community"):
                # Avoid sending sensitive command lines to a second service.
                matches[rule["id"]] = isinstance(process, dict) and rule["_ast"].matches(process)
        grouped = [r for r in rules if "_aggregate" in r]
        aggregates = [r["_aggregate"] for r in grouped]
        flags = [False] * len(grouped)
        if ch_client is not None:
            for indices, sql, params in queries(aggregates, triage_payload, CLICKHOUSE_DATABASE,
                                                 INVESTIGATION_WINDOW_MIN):
                try:
                    ids = [str(grouped[i]["id"]) for i in indices]
                    settings = {
                        "max_execution_time": 2, "max_threads": 2, "max_rows_to_read": 2000000,
                    }
                    if all(re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", key) for key in ids):
                        settings["log_comment"] = "cutos-sigma:" + ",".join(ids)
                    values = ch_client.query(sql, parameters=params, settings=settings).result_rows[0]
                    if len(values) != len(indices):
                        raise ValueError("aggregate response size mismatch")
                    for index, value in zip(indices, values):
                        flags[index] = bool(value)
                except Exception:
                    log.warning("Window evidence unavailable for %d rules", len(indices))
        for rule, flag in zip(grouped, flags):
            matches[rule["id"]] = rule["_aggregate"].combine(triage_payload, flag)
        for rule in rules:
            try:
                hit = self._evaluate_rule(rule, triage_payload, matches[rule["id"]])
                if hit:
                    hits.append(hit)
            except Exception as exc:  # noqa: BLE001
                log.debug("Error evaluating rule %s: %s", rule.get("id"), exc)

        max_sev = max((h.severity for h in hits), default=0)
        return (hits, len(hits), max_sev), version

    def _evaluate_rule(
        self,
        rule: Dict[str, Any],
        payload: Dict[str, Any],
        fired: bool,
    ) -> Optional[SigmaHit]:
        if not fired:
            return None

        return SigmaHit(
            rule_id=str(rule.get("id", "")),
            rule_title=str(rule.get("title", "")),
            severity=_SEVERITY_MAP.get(rule.get("severity", "").lower(), 1),
            category=str(rule.get("category", "unknown")),
            matched_fields={
                "hostname": payload.get("hostname"),
                "source_ip": payload.get("source_ip"),
                "user_id": payload.get("user_id"),
            },
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @property
    def rule_count(self) -> int:
        return len(self._snapshot[0])

    def reload(self) -> None:
        """Hot-reload all rules from disk (called by trainer after model refresh)."""
        self._load_rules()
