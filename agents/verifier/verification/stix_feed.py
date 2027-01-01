"""
STIX 2.1 threat-intelligence feed parser and normalizer.

Converts STIX 2.1 indicator bundles into records matching the ``ioc_cache``
schema consumed by ``agents/verifier/verification/ioc_correlator.py``.
Uses only the Python standard library so it works in minimal containers and CI.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

_INDICATOR_CLAUSE_RE = re.compile(
    r"\[(?P<obj>[a-z0-9\-]+):(?P<field>[a-zA-Z0-9_.\-']+)"
    r"\s*=\s*'(?P<value>[^']+)'\]"
)

_HASH_FIELD_MAP = {
    "hashes.'sha-256'": "sha256",
    "hashes.sha-256": "sha256",
    "hashes.'md5'": "md5",
    "hashes.md5": "md5",
    "hashes.'sha-1'": "sha1",
    "hashes.sha-1": "sha1",
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_HEX_LENGTH_MAP = {"md5": 32, "sha1": 40, "sha256": 64}


@dataclass(frozen=True)
class NormalizedIOC:
    ioc_type: str
    ioc_value: str
    confidence: int
    source: str
    expires_at: str
    labels: tuple[str, ...] = ()
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["labels"] = list(self.labels)
        return data


def _parse_iso_timestamp(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_ioc_value(ioc_type: str, value: str) -> str | None:
    cleaned = value.strip()
    if not cleaned:
        return None

    if ioc_type == "ip":
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            return None
        return str(addr)

    if ioc_type == "domain":
        lowered = cleaned.lower().rstrip(".")
        return lowered if _DOMAIN_RE.match(lowered) else None

    if ioc_type == "url":
        if cleaned.startswith(("http://", "https://")) and len(cleaned) <= 2048:
            return cleaned
        return None

    if ioc_type in _HEX_LENGTH_MAP:
        lowered = cleaned.lower()
        expected = _HEX_LENGTH_MAP[ioc_type]
        if len(lowered) == expected and all(ch in "0123456789abcdef" for ch in lowered):
            return lowered
        return None

    return None


def extract_pattern_iocs(pattern: str) -> list[tuple[str, str]]:
    """Extract supported (ioc_type, ioc_value) pairs from a STIX 2.1 pattern."""
    if not pattern or not isinstance(pattern, str):
        return []

    found: list[tuple[str, str]] = []
    for match in _INDICATOR_CLAUSE_RE.finditer(pattern):
        obj = match.group("obj").lower()
        field = match.group("field").lower()
        raw_value = match.group("value")

        ioc_type: str | None = None
        if obj in ("ipv4-addr", "ipv6-addr") and field == "value":
            ioc_type = "ip"
        elif obj == "domain-name" and field == "value":
            ioc_type = "domain"
        elif obj == "url" and field == "value":
            ioc_type = "url"
        elif obj == "file" and field in _HASH_FIELD_MAP:
            ioc_type = _HASH_FIELD_MAP[field]

        if not ioc_type:
            continue

        validated = _validate_ioc_value(ioc_type, raw_value)
        if validated:
            found.append((ioc_type, validated))

    return found


def parse_stix_bundle(
    bundle: dict[str, Any],
    *,
    source: str = "stix-feed",
    min_confidence: int = 50,
    default_ttl_days: int = 30,
    now: datetime | None = None,
) -> list[NormalizedIOC]:
    """
    Parse a STIX 2.1 bundle into deduplicated, active NormalizedIOC entries.

    When duplicate (ioc_type, ioc_value) pairs appear, the entry with the
    highest confidence is retained.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("Expected a STIX 2.1 object with type='bundle'")

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    default_expiry = ref_now + timedelta(days=max(1, default_ttl_days))
    objects: Iterable[Any] = bundle.get("objects") or []

    deduped: dict[tuple[str, str], NormalizedIOC] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        if obj.get("revoked") is True:
            continue

        raw_conf = obj.get("confidence", 70)
        try:
            confidence = max(0, min(100, int(raw_conf)))
        except (TypeError, ValueError):
            confidence = 0
        if confidence < min_confidence:
            continue

        expires_dt = _parse_iso_timestamp(obj.get("valid_until")) or default_expiry
        if expires_dt <= ref_now:
            continue

        labels = tuple(
            str(label).strip()
            for label in (obj.get("labels") or [])
            if str(label).strip()
        )
        description = str(obj.get("description") or obj.get("name") or "").strip()[:500]
        obj_source = str(obj.get("created_by_ref") or source).strip() or source

        for ioc_type, ioc_value in extract_pattern_iocs(obj.get("pattern", "")):
            candidate = NormalizedIOC(
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                confidence=confidence,
                source=obj_source,
                expires_at=expires_dt.isoformat(),
                labels=labels,
                description=description,
            )
            key = (ioc_type, ioc_value)
            existing = deduped.get(key)
            if existing is None or candidate.confidence > existing.confidence:
                deduped[key] = candidate

    return sorted(deduped.values(), key=lambda item: (-item.confidence, item.ioc_type, item.ioc_value))
