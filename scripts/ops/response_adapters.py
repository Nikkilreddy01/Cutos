"""Pluggable external containment / SOAR response adapters (dry-run default).

Covers Firewall/iptables, AWS Security Group, Cloudflare WAF, Okta, and EDR APIs.
Enforces target safety, dual-approval token presence, and rollback handle generation.
"""
from __future__ import annotations

import ipaddress
import secrets
from typing import Any, Callable

SUPPORTED_ADAPTERS = {"firewall", "aws_sg", "cloudflare", "okta", "edr"}
PROTECTED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("169.254.169.254/32"),
)


def _validate_target(adapter: str, target: str) -> None:
    if not target.strip():
        raise ValueError("target is required")
    if adapter in {"firewall", "aws_sg", "cloudflare"}:
        ip = ipaddress.ip_address(target.strip())
        if any(ip in net for net in PROTECTED_NETWORKS):
            raise ValueError(f"protected network address blocked: {target}")


def execute_response(
    *,
    adapter: str,
    action: str,
    target: str,
    approval_id: str,
    actor: str,
    ttl_seconds: int = 3600,
    dry_run: bool = True,
    sender: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if adapter not in SUPPORTED_ADAPTERS:
        raise ValueError(f"unsupported response adapter: {adapter}")
    if not approval_id.strip() or not actor.strip():
        raise ValueError("approval_id and actor required")
    if not 60 <= ttl_seconds <= 86_400:
        raise ValueError("ttl_seconds must be between 60 and 86400")
    _validate_target(adapter, target)

    rollback_token = f"rb-{secrets.token_hex(6)}"
    envelope = {
        "adapter": adapter,
        "action": action,
        "target": target.strip(),
        "approval_id": approval_id.strip(),
        "actor": actor.strip(),
        "ttl_seconds": ttl_seconds,
        "dry_run": dry_run,
        "rollback_handle": rollback_token,
    }
    if dry_run or sender is None:
        return {**envelope, "status": "dry_run_planned"}
    response = sender(envelope)
    return {**envelope, "status": "executed", "provider_response": response}
