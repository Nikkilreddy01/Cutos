"""Check Hunter's claim using independently stored evidence for this event only."""
import asyncio
import logging
from uuid import UUID

from trace_context import parse_traceparent

log = logging.getLogger(__name__)
SOURCES = ("raw_logs", "network_events", "security_events", "process_events")
CITATIONS = " UNION ALL ".join(
    f"SELECT '{table}' AS source, toString(event_id) AS id FROM {table} "
    "WHERE trace_id = {trace:String} AND event_id = {event:UUID} "
    "AND timestamp BETWEEN now() - INTERVAL 1 DAY AND now() + INTERVAL 5 MINUTE"
    for table in SOURCES
)
ALLOWLIST = """
SELECT toString(entry_type), entry_value FROM allowlist
WHERE active AND (expires_at IS NULL OR expires_at > now())
AND entry_value NOT IN ('','0.0.0.0')
AND ((entry_type='host' AND entry_value={host:String})
  OR (entry_type='ip' AND entry_value={ip:String})
  OR (entry_type='user' AND entry_value={user:String}))
LIMIT 3
"""


async def review(ch, payload, fp, evidence, ioc):
    case = dict(hypothesis=payload.get("finding_type"), citations=[], counter_evidence=[],
                missing=[], ioc_confirmed=ioc.corroborated)
    if fp.fp_feedback_count:
        case["counter_evidence"].append({"prior_false_positives": fp.fp_feedback_count})
    if not evidence.evidence_verified:
        case["missing"].append("verified_anchor")
    trace = parse_traceparent(payload.get("traceparent"))
    try:
        event = str(UUID(str(payload.get("alert_id"))))
        if not trace:
            raise ValueError
    except ValueError:
        case["missing"].append("valid_trace_and_event")
        return case
    params = dict(trace=trace.trace_id, event=event, host=payload.get("hostname") or "",
                  ip=payload.get("source_ip") or "", user=payload.get("user_id") or "")
    settings = dict(max_execution_time=2, max_rows_to_read=2000000, max_threads=2)
    try:
        result = await asyncio.to_thread(ch.query, ALLOWLIST, parameters=params, settings=settings)
        for kind, value in result.result_rows:
            case["counter_evidence"].append({"allowlisted": kind, "value": value})
    except Exception:
        case["missing"].append("allowlist_lookup")
        log.warning("Could not check active exceptions")
    try:
        # Go inserts independently. Back off on empty results while a batch is in flight.
        for delay in (0, 0.4, 0.9, 1.7):
            await asyncio.sleep(delay)
            result = await asyncio.to_thread(ch.query, CITATIONS, parameters=params, settings=settings)
            if result.result_rows:
                case["citations"] = [dict(table=t, event_id=e, trace_id=trace.trace_id)
                                     for t, e in result.result_rows[:4]]
                break
    except Exception:
        log.warning("Could not verify trigger row")
    if not case["citations"]:
        case["missing"].append("trigger_row")
    return case


def needs_review(case):
    # A prior false positive alone cannot disprove an unrelated incident.
    return (not case["citations"] or "allowlist_lookup" in case["missing"]
            or any("allowlisted" in item for item in case["counter_evidence"]))
