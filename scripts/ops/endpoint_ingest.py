"""Unified endpoint & sensor integration layer for Cutos.

Normalizes real output from proven OSS agents (Wazuh agent, osquery, Fleet, Tetragon,
auditd, Sysmon, OpenSCAP, Trivy/OSV, YARA, ClamAV) into Cutos event schemas without
pretending to ship a custom kernel daemon.
"""
from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
SAFE_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}")
ALLOWED_RESPONSE_ACTIONS = {"kill_process", "block_ip", "disable_user", "quarantine_file"}
PROTECTED_USERS = {"root", "admin", "administrator", "system", "cutos", "postgres"}
PROTECTED_PIDS = {0, 1}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _version_tuple(raw: str) -> tuple[int, ...]:
    match = SAFE_VERSION_RE.match(str(raw).strip())
    if not match:
        return ()
    return tuple(int(part) for part in match.group(0).split("."))


# ── 1. Agent Enrollment (authd / mTLS), Remote Config Groups & Upgrade Plan ──

def issue_enrollment_token(agent_name: str, groups: list[str], signing_secret: str) -> dict[str, Any]:
    """Create a short-lived signed enrollment record for Fleet/Wazuh/osquery agents."""
    if not SAFE_ID_RE.fullmatch(agent_name):
        raise ValueError("invalid agent_name")
    if len(signing_secret) < 16:
        raise ValueError("signing_secret must be at least 16 chars")
    clean_groups = sorted({g.strip() for g in groups if SAFE_ID_RE.fullmatch(g.strip())})[:16]
    nonce = secrets.token_hex(16)
    issued_at = _utc_now()
    body = json.dumps({"agent": agent_name, "groups": clean_groups, "nonce": nonce, "issued_at": issued_at}, sort_keys=True)
    sig = hmac.new(signing_secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "agent_name": agent_name,
        "groups": clean_groups,
        "nonce": nonce,
        "issued_at": issued_at,
        "token_sha256": hashlib.sha256(sig.encode("utf-8")).hexdigest(),
        "signature": sig,
        "mtls_required": True,
    }


def validate_remote_group_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate an agent.conf / Fleet remote config push manifest."""
    group = str(config.get("group", "")).strip()
    if not SAFE_ID_RE.fullmatch(group):
        raise ValueError("invalid group name")
    os_family = str(config.get("os", "linux")).lower()
    if os_family not in {"linux", "windows", "macos", "solaris", "aix", "hp-ux"}:
        raise ValueError(f"unsupported os family: {os_family}")
    paths = [str(p).strip() for p in config.get("fim_paths", []) if str(p).strip()][:200]
    queries = [str(q).strip() for q in config.get("scheduled_queries", []) if str(q).strip()][:100]
    return {"group": group, "os": os_family, "fim_paths": paths, "scheduled_queries": queries, "valid": True}


def plan_agent_upgrade(agents: list[dict[str, Any]], target_version: str) -> list[dict[str, Any]]:
    """Produce a staged upgrade plan for Fleet/Wazuh-managed endpoints."""
    target = _version_tuple(target_version)
    if not target:
        raise ValueError("invalid target_version")
    plan: list[dict[str, Any]] = []
    for agent in agents:
        current = str(agent.get("version", "0.0.0"))
        cur_t = _version_tuple(current)
        if cur_t and cur_t < target:
            plan.append({
                "agent_id": str(agent.get("id", "")),
                "hostname": str(agent.get("hostname", "")),
                "current_version": current,
                "target_version": target_version,
                "action": "upgrade_via_fleet_or_wazuh",
            })
    return plan


# ── 2. Agentless SSH / WinRM Poll Output Normalizer ──

def normalize_agentless_poll(record: dict[str, Any]) -> dict[str, Any]:
    protocol = str(record.get("protocol", "ssh")).lower()
    if protocol not in {"ssh", "winrm", "snmp"}:
        raise ValueError(f"unsupported agentless protocol: {protocol}")
    host = str(record.get("host", "")).strip()
    if not SAFE_ID_RE.fullmatch(host):
        raise ValueError("invalid host")
    output = str(record.get("output", ""))
    return {
        "event_type": "agentless_poll",
        "protocol": protocol,
        "hostname": host,
        "command": str(record.get("command", ""))[:256],
        "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
        "output_preview": output[:1024],
        "timestamp": str(record.get("timestamp") or _utc_now()),
    }


# ── 3. FIM (syscheck), Content Diff, Windows Registry & Who-Data ──

def normalize_fim_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize Linux auditd / Windows Sysmon / Wazuh syscheck / osquery FIM events."""
    target_kind = str(raw.get("target_kind", "file")).lower()
    if target_kind not in {"file", "registry_key", "registry_value"}:
        raise ValueError(f"unsupported FIM target_kind: {target_kind}")
    path = str(raw.get("path", "")).strip()
    if not path:
        raise ValueError("FIM path is required")
    before = raw.get("content_before")
    after = raw.get("content_after")
    unified_diff = ""
    if isinstance(before, str) and isinstance(after, str) and before != after:
        diff_lines = list(
            difflib.unified_diff(
                before.splitlines(),
                after.splitlines(),
                fromfile=f"{path} (before)",
                tofile=f"{path} (after)",
                lineterm="",
                n=2,
            )
        )
        unified_diff = "\n".join(diff_lines[:120])
    who = raw.get("audit") or {}
    return {
        "event_type": "fim",
        "target_kind": target_kind,
        "action": str(raw.get("action", "modified")).lower(),
        "hostname": str(raw.get("hostname", "unknown")),
        "path": path[:1024],
        "sha256_before": str(raw.get("sha256_before", "")),
        "sha256_after": str(raw.get("sha256_after", "")),
        "perms": str(raw.get("perms", "")),
        "owner": str(raw.get("owner", "")),
        "diff": unified_diff,
        "who_user": str(who.get("user", raw.get("who_user", ""))),
        "who_uid": who.get("uid", raw.get("who_uid")),
        "who_process": str(who.get("process", raw.get("who_process", ""))),
        "mitre_technique": "T1565.001" if target_kind == "file" else "T1112",
        "timestamp": str(raw.get("timestamp") or _utc_now()),
    }


# ── 4. System Inventory (syscollector / osquery) ──

def normalize_inventory_snapshot(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_type": "host_inventory",
        "hostname": str(raw.get("hostname", "unknown")),
        "os_name": str(raw.get("os_name", "")),
        "os_version": str(raw.get("os_version", "")),
        "cpu_cores": max(0, int(raw.get("cpu_cores", 0))),
        "memory_mb": max(0, int(raw.get("memory_mb", 0))),
        "packages": [
            {"name": str(p.get("name", "")).lower(), "version": str(p.get("version", ""))}
            for p in raw.get("packages", [])[:5000]
            if p.get("name")
        ],
        "listening_ports": list(raw.get("listening_ports", []))[:1000],
        "processes": list(raw.get("processes", []))[:2000],
        "hotfixes": [str(h) for h in raw.get("hotfixes", [])[:500]],
        "collected_at": str(raw.get("collected_at") or _utc_now()),
    }


# ── 5. Vulnerability Detection (CVE Matching vs OSV / NVD / Trivy Feed) ──

def match_vulnerabilities(inventory: dict[str, Any], cve_feed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Join normalized host packages against OSV/NVD/Trivy CVE entries."""
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for entry in cve_feed:
        pkg = str(entry.get("package", "")).lower().strip()
        if pkg:
            by_pkg.setdefault(pkg, []).append(entry)

    findings: list[dict[str, Any]] = []
    host = str(inventory.get("hostname", "unknown"))
    for pkg in inventory.get("packages", []):
        name = str(pkg.get("name", "")).lower().strip()
        installed = str(pkg.get("version", "")).strip()
        inst_t = _version_tuple(installed)
        for cve in by_pkg.get(name, []):
            fixed = str(cve.get("fixed_version", "")).strip()
            fixed_t = _version_tuple(fixed)
            if fixed_t and inst_t and inst_t < fixed_t:
                findings.append({
                    "event_type": "vulnerability",
                    "hostname": host,
                    "package": name,
                    "installed_version": installed,
                    "fixed_version": fixed,
                    "cve_id": str(cve.get("cve_id", "")),
                    "severity": str(cve.get("severity", "medium")).lower(),
                    "cvss": float(cve.get("cvss", 0.0)),
                })
    findings.sort(key=lambda f: (-f["cvss"], f["cve_id"]))
    return findings


# ── 6. Security Configuration Assessment (SCA / CIS / OpenSCAP) ──

def normalize_sca_results(hostname: str, policy_id: str, checks: list[dict[str, Any]]) -> dict[str, Any]:
    passed = sum(1 for c in checks if str(c.get("result", "")).lower() == "pass")
    failed = sum(1 for c in checks if str(c.get("result", "")).lower() == "fail")
    total_scored = passed + failed
    score = round((passed / total_scored) * 100.0, 1) if total_scored > 0 else 0.0
    return {
        "event_type": "sca_assessment",
        "hostname": hostname,
        "policy_id": policy_id,
        "passed": passed,
        "failed": failed,
        "score_percent": score,
        "failed_checks": [
            {"id": str(c.get("id", "")), "title": str(c.get("title", "")), "rationale": str(c.get("rationale", ""))[:300]}
            for c in checks
            if str(c.get("result", "")).lower() == "fail"
        ][:200],
        "assessed_at": _utc_now(),
    }


# ── 7. Rootcheck / Hidden Process & Port Detector Normalizer ──

def normalize_rootcheck_event(raw: dict[str, Any]) -> dict[str, Any]:
    finding = str(raw.get("finding_kind", "anomaly")).lower()
    if finding not in {"hidden_process", "hidden_port", "trojan_signature", "promiscuous_if", "anomaly"}:
        finding = "anomaly"
    return {
        "event_type": "rootcheck",
        "hostname": str(raw.get("hostname", "unknown")),
        "finding_kind": finding,
        "target": str(raw.get("target", ""))[:256],
        "detail": str(raw.get("detail", ""))[:500],
        "severity": "critical" if finding in {"hidden_process", "trojan_signature"} else "high",
        "mitre_technique": "T1014",
        "timestamp": str(raw.get("timestamp") or _utc_now()),
    }


# ── 8. YARA & ClamAV Malware Parsers ──

def normalize_yara_hit(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_type": "malware_yara",
        "hostname": str(raw.get("hostname", "unknown")),
        "rule": str(raw.get("rule", "unknown")),
        "namespace": str(raw.get("namespace", "default")),
        "file_path": str(raw.get("file_path", ""))[:1024],
        "file_sha256": str(raw.get("file_sha256", "")),
        "tags": [str(t) for t in raw.get("tags", [])[:20]],
        "severity": "critical",
        "mitre_technique": "T1204",
        "timestamp": str(raw.get("timestamp") or _utc_now()),
    }


_CLAM_RE = re.compile(r"^(?P<path>.+?):\s+(?P<sig>[A-Za-z0-9._-]+)\s+FOUND\s*$")


def parse_clamav_line(line: str, hostname: str = "unknown") -> dict[str, Any] | None:
    match = _CLAM_RE.match(line.strip())
    if not match:
        return None
    return {
        "event_type": "malware_clamav",
        "hostname": hostname,
        "file_path": match.group("path")[:1024],
        "signature": match.group("sig"),
        "severity": "critical",
        "mitre_technique": "T1204",
        "timestamp": _utc_now(),
    }


# ── 9. Periodic Command Output Diff Watcher (full_command / osquery) ──

def diff_command_output(command_id: str, hostname: str, previous_output: str, current_output: str) -> dict[str, Any]:
    changed = previous_output != current_output
    diff_lines = (
        list(difflib.unified_diff(previous_output.splitlines(), current_output.splitlines(), lineterm="", n=1))[:80]
        if changed
        else []
    )
    return {
        "event_type": "command_diff",
        "command_id": command_id,
        "hostname": hostname,
        "changed": changed,
        "previous_sha256": hashlib.sha256(previous_output.encode("utf-8")).hexdigest(),
        "current_sha256": hashlib.sha256(current_output.encode("utf-8")).hexdigest(),
        "diff": "\n".join(diff_lines),
        "timestamp": _utc_now(),
    }


# ── 10. Active Endpoint Response Command Envelope (via Wazuh/Fleet/EDR) ──

def build_active_response_command(
    *,
    action: str,
    hostname: str,
    target: str,
    actor: str,
    approval_id: str,
    dry_run: bool = True,
    ttl_seconds: int = 3600,
) -> dict[str, Any]:
    """Build a strictly guarded active-response envelope for external endpoint agents."""
    if action not in ALLOWED_RESPONSE_ACTIONS:
        raise ValueError(f"unsupported action: {action}")
    if not SAFE_ID_RE.fullmatch(hostname):
        raise ValueError("invalid hostname")
    if not approval_id.strip():
        raise ValueError("approval_id required")
    if ttl_seconds < 60 or ttl_seconds > 86_400:
        raise ValueError("ttl_seconds must be 60..86400")
    if action == "disable_user" and target.lower() in PROTECTED_USERS:
        raise ValueError(f"protected account cannot be disabled: {target}")
    if action == "kill_process" and target.isdigit() and int(target) in PROTECTED_PIDS:
        raise ValueError(f"protected PID cannot be killed: {target}")
    return {
        "command_id": f"ar-{secrets.token_hex(6)}",
        "action": action,
        "hostname": hostname,
        "target": target[:256],
        "requested_by": actor,
        "approval_id": approval_id,
        "dry_run": dry_run,
        "ttl_seconds": ttl_seconds,
        "adapter": "wazuh_or_fleet_agent",
        "created_at": _utc_now(),
    }
