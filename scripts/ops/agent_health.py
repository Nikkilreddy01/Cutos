"""Host metadata label registry and disconnected-agent keepalive evaluator.

Works with external agents (Wazuh, osquery/Fleet, Tetragon, Vector) without requiring
a custom kernel daemon. Pure evaluation functions are unit-testable offline.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SAFE_LABEL_KEY_RE = re.compile(r"^[a-z0-9_.-]{1,48}$")
SAFE_LABEL_VAL_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,96}$")


def validate_labels(labels: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    if len(labels) > 32:
        raise ValueError("at most 32 labels per host")
    for key, value in labels.items():
        if not isinstance(key, str) or not SAFE_LABEL_KEY_RE.fullmatch(key):
            raise ValueError(f"invalid label key: {key!r}")
        if not isinstance(value, str) or not SAFE_LABEL_VAL_RE.fullmatch(value):
            raise ValueError(f"invalid label value for {key!r}")
        clean[key] = value
    return clean


def set_host_labels(registry_path: Path, hostname: str, labels: dict[str, str]) -> dict[str, dict[str, str]]:
    if not SAFE_HOST_RE.fullmatch(hostname):
        raise ValueError("invalid hostname")
    clean = validate_labels(labels)
    data: dict[str, dict[str, str]] = {}
    if registry_path.exists():
        data = json.loads(registry_path.read_text(encoding="utf-8"))
    data[hostname] = {**data.get(hostname, {}), **clean}
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    registry_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return data


def filter_hosts_by_label(registry: dict[str, dict[str, str]], key: str, value: str) -> list[str]:
    return sorted(host for host, tags in registry.items() if tags.get(key) == value)


def evaluate_heartbeats(
    heartbeats: list[dict[str, Any]],
    now_epoch: float,
    stale_after_seconds: int = 300,
    critical_after_seconds: int = 900,
) -> list[dict[str, Any]]:
    """Return disconnected/stale agent alerts from per-host heartbeat timestamps."""
    if stale_after_seconds <= 0 or critical_after_seconds < stale_after_seconds:
        raise ValueError("invalid heartbeat thresholds")
    alerts: list[dict[str, Any]] = []
    for item in heartbeats:
        host = str(item.get("hostname", "")).strip()
        last_seen = float(item.get("last_seen_epoch", 0))
        if not host or not SAFE_HOST_RE.fullmatch(host):
            continue
        age = max(0.0, now_epoch - last_seen)
        if age >= critical_after_seconds:
            severity = "critical"
            state = "disconnected"
        elif age >= stale_after_seconds:
            severity = "warning"
            state = "stale"
        else:
            continue
        alerts.append(
            {
                "hostname": host,
                "state": state,
                "severity": severity,
                "seconds_since_heartbeat": int(age),
                "labels": item.get("labels", {}),
                "reason": "agent_heartbeat_timeout",
            }
        )
    alerts.sort(key=lambda a: (-a["seconds_since_heartbeat"], a["hostname"]))
    return alerts
