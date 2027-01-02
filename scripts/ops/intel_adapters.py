"""Cached, rate-limited threat-intel & SOAR integration adapters.

Supports VirusTotal, AbuseIPDB, Maltiverse, and Shuffle webhook triggers.
Never hardcodes API keys; reads from environment or explicit caller config and runs
cleanly against injected test transports.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

SUPPORTED_INTEL_PROVIDERS = {"virustotal", "abuseipdb", "maltiverse", "shuffle"}


@dataclass
class CachedIntelClient:
    provider: str
    api_key_env: str
    ttl_seconds: int = 3600
    min_interval_seconds: float = 0.0
    _cache: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    _last_call: float = 0.0

    def lookup(
        self,
        indicator: str,
        transport: Callable[[str, str, str], dict[str, Any]],
        *,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        if self.provider not in SUPPORTED_INTEL_PROVIDERS:
            raise ValueError(f"unsupported provider: {self.provider}")
        ind = indicator.strip()
        if not ind:
            raise ValueError("indicator is required")
        now = time.monotonic() if now_epoch is None else now_epoch
        cached = self._cache.get(ind)
        if cached and now < cached[0]:
            return {**cached[1], "cache_hit": True}

        api_key = os.getenv(self.api_key_env, "")
        if not api_key:
            return {
                "provider": self.provider,
                "indicator": ind,
                "status": "needs_deployment_api_key",
                "cache_hit": False,
                "malicious_score": None,
            }
        if self.min_interval_seconds > 0 and (now - self._last_call) < self.min_interval_seconds:
            return {"provider": self.provider, "indicator": ind, "status": "rate_limited", "cache_hit": False}

        self._last_call = now
        raw = transport(self.provider, ind, api_key)
        score = float(raw.get("malicious_score", raw.get("abuseConfidenceScore", 0.0)))
        result = {
            "provider": self.provider,
            "indicator": ind,
            "status": "ok",
            "cache_hit": False,
            "malicious_score": round(score, 2),
            "verdict": "malicious" if score >= 50 else "suspicious" if score >= 20 else "clean",
            "raw": raw,
        }
        self._cache[ind] = (now + self.ttl_seconds, result)
        return result


def build_shuffle_payload(workflow_id: str, alert_id: str, severity: str, context: dict[str, Any]) -> dict[str, Any]:
    if not workflow_id.strip() or not alert_id.strip():
        raise ValueError("workflow_id and alert_id required")
    return {
        "workflow_id": workflow_id.strip(),
        "source": "cutos",
        "alert_id": alert_id.strip(),
        "severity": severity.lower(),
        "context": context,
    }
