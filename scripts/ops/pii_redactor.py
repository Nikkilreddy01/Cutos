#!/usr/bin/env python3
"""
Configurable PII redaction / masking policy engine for logs and exports.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "bearer_token": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"),
}

SENSITIVE_KEYS = frozenset({"password", "passwd", "secret", "token", "api_key", "authorization", "cookie"})


def redact_string(text: str, *, mode: str = "mask", salt: str = "") -> str:
    def _replace(kind: str, match: re.Match[str]) -> str:
        if mode == "hash":
            digest = hashlib.sha256((salt + match.group(0)).encode("utf-8")).hexdigest()[:12]
            return f"[{kind}:{digest}]"
        return f"[REDACTED_{kind.upper()}]"

    out = text
    for kind, pattern in PATTERNS.items():
        out = pattern.sub(lambda m, k=kind: _replace(k, m), out)
    return out


def redact_record(record: dict[str, Any], *, mode: str = "mask", salt: str = "") -> dict[str, Any]:
    """Return a copy of a JSON record with sensitive keys and inline PII masked."""
    cleaned: dict[str, Any] = {}
    for key, val in record.items():
        if key.lower() in SENSITIVE_KEYS:
            cleaned[key] = "[REDACTED_SECRET]"
        elif isinstance(val, str):
            cleaned[key] = redact_string(val, mode=mode, salt=salt)
        elif isinstance(val, dict):
            cleaned[key] = redact_record(val, mode=mode, salt=salt)
        elif isinstance(val, list):
            cleaned[key] = [
                redact_string(x, mode=mode, salt=salt) if isinstance(x, str) else x
                for x in val
            ]
        else:
            cleaned[key] = val
    return cleaned
