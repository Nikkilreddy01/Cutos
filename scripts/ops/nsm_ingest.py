"""Network Security Monitoring (Suricata EVE, Zeek, JA4) & live osquery interrogation layer."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

JA4_RE = re.compile(r"^[tq]\d{2}[di]\d{4}[h0-9a-z_]{1,2}_[a-f0-9]{12}_[a-f0-9]{12}$")
ALLOWED_OSQUERY_TABLES = {
    "processes",
    "listening_ports",
    "process_open_sockets",
    "logged_in_users",
    "users",
    "interface_addresses",
    "startup_items",
    "crontab",
    "deb_packages",
    "rpm_packages",
    "programs",
    "os_version",
}
_SQL_FORBIDDEN = re.compile(r"(;|--|\b(?:ATTACH|DETACH|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|PRAGMA|LOAD_EXTENSION)\b)", re.I)
_FROM_RE = re.compile(r"\bFROM\s+([a-zA-Z0-9_]+)", re.I)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_suricata_eve(eve: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Suricata EVE JSON record (alert, dns, tls, flow, fileinfo)."""
    ev_type = str(eve.get("event_type", "unknown")).lower()
    alert = eve.get("alert") or {}
    tls = eve.get("tls") or {}
    dns = eve.get("dns") or {}
    fileinfo = eve.get("fileinfo") or {}
    ja4 = str(tls.get("ja4", "")).strip()
    return {
        "source_sensor": "suricata",
        "event_type": f"nsm_{ev_type}",
        "timestamp": str(eve.get("timestamp") or _utc_now()),
        "src_ip": str(eve.get("src_ip", "")),
        "src_port": int(eve.get("src_port", 0) or 0),
        "dst_ip": str(eve.get("dest_ip", "")),
        "dst_port": int(eve.get("dest_port", 0) or 0),
        "proto": str(eve.get("proto", "")).upper(),
        "signature": str(alert.get("signature", "")),
        "signature_id": alert.get("signature_id"),
        "severity": int(alert.get("severity", 0) or 0),
        "category": str(alert.get("category", "")),
        "sni": str(tls.get("sni", "")),
        "ja4": ja4 if (not ja4 or JA4_RE.fullmatch(ja4)) else "",
        "dns_query": str(dns.get("rrname", "")),
        "file_sha256": str(fileinfo.get("sha256", "")),
    }


def normalize_zeek_event(log_type: str, row: dict[str, Any]) -> dict[str, Any]:
    """Normalize Zeek JSON logs (conn, dns, ssl, files) including SHA-256 and JA4."""
    kind = log_type.lower().strip()
    if kind not in {"conn", "dns", "ssl", "files", "http"}:
        raise ValueError(f"unsupported Zeek log_type: {log_type}")
    ja4 = str(row.get("ja4", "")).strip()
    return {
        "source_sensor": "zeek",
        "event_type": f"zeek_{kind}",
        "timestamp": str(row.get("ts") or _utc_now()),
        "uid": str(row.get("uid", "")),
        "src_ip": str(row.get("id.orig_h", row.get("src_ip", ""))),
        "src_port": int(row.get("id.orig_p", row.get("src_port", 0)) or 0),
        "dst_ip": str(row.get("id.resp_h", row.get("dst_ip", ""))),
        "dst_port": int(row.get("id.resp_p", row.get("dst_port", 0)) or 0),
        "proto": str(row.get("proto", "")).upper(),
        "dns_query": str(row.get("query", "")),
        "sni": str(row.get("server_name", "")),
        "ja4": ja4 if (not ja4 or JA4_RE.fullmatch(ja4)) else "",
        "file_sha256": str(row.get("sha256", "")),
        "mime_type": str(row.get("mime_type", "")),
    }


def build_live_host_query(hostname: str, sql: str) -> dict[str, Any]:
    """Validate and wrap a read-only live host interrogation query for Fleet/osquery API."""
    clean_sql = sql.strip()
    if not clean_sql.upper().startswith("SELECT "):
        raise ValueError("Only SELECT queries are permitted for live host interrogation")
    if _SQL_FORBIDDEN.search(clean_sql):
        raise ValueError("Forbidden SQL token in live host query")
    tables = [t.lower() for t in _FROM_RE.findall(clean_sql)]
    if not tables:
        raise ValueError("Query must specify a valid osquery table")
    disallowed = [t for t in tables if t not in ALLOWED_OSQUERY_TABLES]
    if disallowed:
        raise ValueError(f"Table(s) not allowlisted for live interrogation: {', '.join(disallowed)}")
    return {
        "hostname": hostname,
        "adapter": "fleet_osquery_live_query",
        "sql": clean_sql,
        "query_sha256": hashlib.sha256(clean_sql.encode("utf-8")).hexdigest(),
        "read_only": True,
        "created_at": _utc_now(),
    }
