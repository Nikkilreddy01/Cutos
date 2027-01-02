"""Reusable cursor-checkpointed cloud & SaaS audit puller adapters.

Supports AWS (CloudTrail/S3/GuardDuty/WAF/CloudWatch), Azure/Entra/M365/Graph,
GCP (Pub/Sub & Audit Logs), GitHub Enterprise, Office 365, and Docker daemon audits.
All adapters require an explicit callable transport so tests run 100% offline with fixtures,
and checkpoints advance ONLY after caller confirms downstream acknowledgement.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SUPPORTED_PROVIDERS = {
    "aws_cloudtrail",
    "aws_guardduty",
    "aws_waf",
    "aws_cloudwatch",
    "azure_entra",
    "azure_m365_graph",
    "gcp_audit",
    "gcp_pubsub",
    "github_audit",
    "office365",
    "docker_events",
}


@dataclass
class CheckpointStore:
    path: Path
    _state: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.path.exists():
            self._state = json.loads(self.path.read_text(encoding="utf-8"))

    def get(self, key: str) -> str | None:
        return self._state.get(key)

    def commit(self, key: str, cursor: str) -> None:
        self._state[key] = cursor
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.path)


def normalize_cloud_event(provider: str, raw: dict[str, Any]) -> dict[str, Any]:
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"unsupported provider: {provider}")
    if provider.startswith("aws_"):
        return {
            "provider": provider,
            "source": str(raw.get("eventSource", raw.get("service", provider))),
            "action": str(raw.get("eventName", raw.get("type", "event"))),
            "actor": str((raw.get("userIdentity") or {}).get("arn", raw.get("actor", ""))),
            "src_ip": str(raw.get("sourceIPAddress", "")),
            "timestamp": str(raw.get("eventTime", raw.get("updatedAt", ""))),
            "raw": raw,
        }
    if provider.startswith("azure_") or provider == "office365":
        return {
            "provider": provider,
            "source": str(raw.get("loggedByService", provider)),
            "action": str(raw.get("activityDisplayName", raw.get("Operation", "event"))),
            "actor": str(raw.get("userPrincipalName", raw.get("UserId", ""))),
            "src_ip": str(raw.get("ipAddress", raw.get("ClientIP", ""))),
            "timestamp": str(raw.get("activityDateTime", raw.get("CreationTime", ""))),
            "raw": raw,
        }
    if provider.startswith("gcp_"):
        proto = raw.get("protoPayload") or {}
        auth = proto.get("authenticationInfo") or {}
        return {
            "provider": provider,
            "source": str(proto.get("serviceName", provider)),
            "action": str(proto.get("methodName", "pubsub_message")),
            "actor": str(auth.get("principalEmail", "")),
            "src_ip": str((proto.get("requestMetadata") or {}).get("callerIp", "")),
            "timestamp": str(raw.get("timestamp", "")),
            "raw": raw,
        }
    return {
        "provider": provider,
        "source": provider,
        "action": str(raw.get("action", raw.get("Action", "event"))),
        "actor": str(raw.get("actor", "")),
        "src_ip": str(raw.get("actor_ip", "")),
        "timestamp": str(raw.get("created_at", raw.get("time", ""))),
        "raw": raw,
    }


def pull_paginated(
    *,
    provider: str,
    checkpoint_key: str,
    store: CheckpointStore,
    fetch_page: Callable[[str | None], tuple[list[dict[str, Any]], str | None]],
    emit_batch: Callable[[list[dict[str, Any]]], bool],
    max_pages: int = 10,
) -> dict[str, Any]:
    """Pull paginated audit events and advance checkpoint ONLY after emit_batch returns True."""
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"unsupported provider: {provider}")
    cursor = store.get(checkpoint_key)
    pages = 0
    total_events = 0
    acked = True
    while pages < max_pages:
        raw_events, next_cursor = fetch_page(cursor)
        normalized = [normalize_cloud_event(provider, e) for e in raw_events]
        if normalized:
            if not emit_batch(normalized):
                acked = False
                break
            total_events += len(normalized)
        pages += 1
        if next_cursor:
            store.commit(checkpoint_key, next_cursor)
            cursor = next_cursor
        else:
            break
    return {"provider": provider, "pages": pages, "events": total_events, "cursor": cursor, "acked": acked}
