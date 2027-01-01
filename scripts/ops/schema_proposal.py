"""Generate review-only projections. No event values are written to the proposal."""
import csv
import json
import re

SAFE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,47}")
SENSITIVE = re.compile(r"email|phone|name|password|secret|token|address|user|ssn|cookie|auth|key", re.I)
PII = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+|\b\d{3}-\d{2}-\d{4}\b|\+?\d[\d ()-]{8,}\d")


def propose(stream, fmt):
    fields, masked = {}, set()
    header = None
    for _ in range(1000):
        raw = stream.readline(65537)
        if not raw:
            break
        if len(raw) > 65536:
            raise ValueError("oversized sample")
        line = raw.decode("utf8").strip()
        if fmt == "csv":
            values = next(csv.reader([line], strict=True))
            if header is None:
                header = values
                if len(set(header)) != len(header):
                    raise ValueError("duplicate columns")
                continue
            row = dict(zip(header, values, strict=True))
        elif fmt == "syslog":
            match = re.match(r"^<(\d{1,3})>(.*)", line)
            if not match:
                raise ValueError("expected syslog priority")
            row = {"priority": int(match[1]), "message": match[2]}
        else:
            row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError("expected object")
        for key, value in row.items():
            if not SAFE.fullmatch(key) or (key not in fields and len(fields) >= 32):
                continue
            kinds = fields.setdefault(key, set())
            kinds.add(type(value).__name__)
            if (SENSITIVE.search(key) or key.lower() in {"message", "body", "raw"}
                    or isinstance(value, (dict, list)) or PII.search(str(value))):
                masked.add(key)
    if not fields:
        raise ValueError("no safe fields")
    # Only allow numeric/boolean values through. New text is opaque until approved.
    vrl = ["out = {}"]
    columns = []
    for key, kinds in fields.items():
        expr = f'."{key}"'
        if key in masked or not kinds <= {"int", "float", "bool"}:
            masked.add(key)
            value = '"[redacted]"'
        else:
            value = f'if is_integer({expr}) || is_float({expr}) || is_boolean({expr}) {{ to_string!({expr}) }} else {{ "[redacted]" }}'
        vrl.append(f'out."{key}" = {value}')
        columns.append(f"metadata['{key}'] AS `field_{key}`")
    vrl.append(". = { \"metadata\": out, \"source\": \"profiled\" }")
    ddl = ("CREATE MATERIALIZED VIEW clif_logs.profiled_review ENGINE = MergeTree ORDER BY tuple() AS "
           "SELECT " + ", ".join(columns) + " FROM clif_logs.raw_logs WHERE source = 'profiled'")
    return {"approval_required": True, "types": {k: sorted(v) for k, v in fields.items()},
            "masked": sorted(masked), "vrl": "\n".join(vrl), "ddl": ddl}
