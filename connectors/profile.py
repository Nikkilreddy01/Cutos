"""Offline schema review. Never render a sample key or value as VRL or SQL."""
import csv
import json
import re
from collections import Counter

MAX_ROWS, MAX_KEYS = 1000, 64
MAX_LINE, MAX_BYTES = 65536, 8 * 1024 * 1024
# Only common non-identity counters with bounded integer ranges can be proposed.
LIMITS = {
    "status_code": 599, "duration_ms": 86400000, "latency_ms": 86400000,
    "bytes_sent": 2**40, "bytes_received": 2**40, "retry_count": 10000,
    "syslog_priority": 191,
}
SENSITIVE = re.compile(r"pass|secret|auth|token|key|account|user|email|phone|address|ip|cookie|name|session|card", re.I)


def kind(value, fmt):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        if fmt == "csv" and re.fullmatch(r"[0-9]{1,13}", value):
            return "integer"
        return "string"
    return "object" if isinstance(value, dict) else "array"


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError
    return row


def _rows(stream, fmt):
    total = 0
    header = None
    for i in range(MAX_ROWS + int(fmt == "csv")):
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        total += len(line)
        if len(line) > MAX_LINE or total > MAX_BYTES:
            raise ValueError("Profile byte limit exceeded")
        try:
            text = line.decode("utf-8")
            if fmt == "jsonl":
                row = json.loads(text, object_pairs_hook=_unique)
            elif fmt == "csv":
                cells = next(csv.reader([text], strict=True))
                if header is None:
                    if not cells or len(set(cells)) != len(cells) or len(cells) > MAX_KEYS:
                        raise ValueError
                    header = cells
                    continue
                row = dict(zip(header, cells, strict=True))
            elif fmt == "syslog":
                match = re.match(r"^<([0-9]{1,3})>", text)
                if not match or int(match[1]) > 191:
                    raise ValueError
                row = {"syslog_priority": int(match[1]), "message": text}
            else:
                raise ValueError
            if not isinstance(row, dict) or not 1 <= len(row) <= MAX_KEYS:
                raise ValueError
        except (ValueError, csv.Error, RecursionError, StopIteration):
            raise ValueError(f"Invalid {fmt} sample at line {i+1}") from None
        yield row


def profile(path, fmt):
    fields = {}
    excluded = set()
    rows = 0
    with path.open("rb") as stream:
        for row in _rows(stream, fmt):
            rows += 1
            for key, value in row.items():
                if len(key) > 128 or (len(fields) >= MAX_KEYS and key not in fields):
                    raise ValueError("Profile field limit exceeded")
                field_type = kind(value, fmt)
                fields.setdefault(key, Counter())[field_type] += 1
                if (key not in LIMITS or field_type != "integer"
                        or not 0 <= int(value) <= LIMITS[key]):
                    excluded.add(key)
    if not rows:
        raise ValueError("No records to profile")
    columns = sorted(set(fields) - excluded)
    # Propose only stable fields found in at least half the sample.
    columns = [k for k in columns if fields[k]["integer"] * 2 >= rows]
    report = []
    for i, (key, counts) in enumerate(fields.items(), 1):
        report.append({"field": key if key in LIMITS else f"withheld_{i}", "types": dict(counts),
                       "sensitive_name": bool(SENSITIVE.search(key)), "project": key in columns})
    return {"requires_review": True, "rows": rows, "format": fmt, "fields": report,
            "vrl": _vrl(columns, fmt), "materialized_view": _view(columns) if columns else None}


def _vrl(columns, fmt):
    # Replace the entire event. Unknown fields introduced after profiling also disappear.
    lines = ["projected = {}"]
    if fmt == "syslog":
        lines += ['pri, err = parse_regex(string(.message) ?? "", r\'^<(?P<priority>[0-9]{1,3})>\')',
                  'if err == null { .syslog_priority = to_int(pri.priority) ?? -1 } else { .syslog_priority = -1 }']
    for name in columns:
        if fmt == "csv":
            lines += [f'raw = string(.{name}) ?? ""',
                      "n = if match(raw, r'^[0-9]{1,13}$') { to_int(raw) ?? -1 } else { -1 }"]
        elif fmt == "syslog":
            lines.append("n = .syslog_priority")
        else:
            lines.append(f"n = int(.{name}) ?? -1")
        lines += [f"if n >= 0 && n <= {LIMITS[name]} {{ projected.{name} = to_string(n) }}"]
    lines += [
        '. = {"source": "reviewed_profile", "clif_event_type": "raw", "level": "INFO", "message": "Redacted telemetry", "metadata": projected}',
        '.timestamp = now()',
        '.ingest_ms = to_unix_timestamp(now(), unit: "milliseconds")',
        'trace = replace(uuid_v4(), "-", "")',
        'span = slice!(replace(uuid_v4(), "-", ""), 0, 16)',
        '.traceparent = "00-" + trace + "-" + span + "-01"',
        '.kafka_headers = {"traceparent": .traceparent}',
    ]
    return "\n".join(lines)


def _view(columns):
    select = ",\n  ".join(f"toUInt64OrNull(metadata['{k}']) AS {k}" for k in columns)
    return ("CREATE MATERIALIZED VIEW clif_logs.reviewed_profile_mv\n"
            "ENGINE = MergeTree ORDER BY (timestamp, event_id)\n"
            "TTL toDateTime(timestamp) + INTERVAL 7 DAY DELETE\n"
            f"AS SELECT timestamp, event_id,\n  {select}\n"
            "FROM clif_logs.raw_logs WHERE source = 'reviewed_profile'")
