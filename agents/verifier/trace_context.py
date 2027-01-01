"""
W3C Trace Context (traceparent) helpers for correlating events across
Vector -> Redpanda -> consumer-go -> triage -> hunter -> verifier.

Uses only the Python standard library so any agent can propagate trace IDs
without requiring an OpenTelemetry SDK install.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

_TRACEPARENT_RE = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-(?P<span_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)


@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    span_id: str
    flags: str = "01"
    version: str = "00"

    def to_header(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.flags}"


def new_trace_context(*, sampled: bool = True) -> TraceContext:
    """Create a fresh W3C trace context."""
    return TraceContext(
        trace_id=secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        flags="01" if sampled else "00",
    )


def parse_traceparent(header: str | None) -> TraceContext | None:
    """Parse a W3C traceparent header, returning None if missing or invalid."""
    if not isinstance(header, str) or len(header) != 55 or not header.startswith("00-"):
        return None
    match = _TRACEPARENT_RE.match(header)
    if not match:
        return None
    trace_id = match.group("trace_id")
    span_id = match.group("span_id")
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return TraceContext(
        version=match.group("version"),
        trace_id=trace_id,
        span_id=span_id,
        flags=match.group("flags"),
    )


def child_context(parent_header: str | None) -> TraceContext:
    """Derive a child span preserving trace_id when parent header is valid."""
    parent = parse_traceparent(parent_header)
    if parent is None:
        return new_trace_context()
    return TraceContext(
        version="00",
        trace_id=parent.trace_id,
        span_id=secrets.token_hex(8),
        flags=parent.flags,
    )


def propagate(source: dict, target: dict) -> None:
    """Add one child span and carry the original ingress clock, never event time."""
    target["traceparent"] = child_context(source.get("traceparent")).to_header()
    start = source.get("ingest_ms")
    target["ingest_ms"] = start if type(start) is int and 0 < start < 2**63 else 0


def trace_headers(payload: dict) -> list[tuple[str, bytes]]:
    return [("traceparent", payload["traceparent"].encode("ascii"))]
