"""Validated Cutos window aggregates shared by Hunter and historical replay."""
from collections import defaultdict
from dataclasses import dataclass
import re

TABLES = {
    "network_events": {"detection_rule", "protocol", "dst_port", "dns_query"},
    "security_events": {"category", "mitre_tactic", "source"},
}
METRICS = {"count": "countIf(", "distinct_ports": "uniqExactIf(dst_port, ",
           "distinct_destinations": "uniqExactIf(dst_ip, ",
           "distinct_rules": "uniqExactIf(detection_rule, ", "bytes_sent": "sumIf(bytes_sent, "}
KEYS = {"hostname": "hostname", "source_ip": "toString(src_ip)"}


@dataclass(frozen=True)
class Aggregate:
    table: str
    group: tuple
    metric: str
    threshold: int
    filters: tuple
    keywords: tuple
    condition: str
    sequence: tuple = ()
    keyword_mode: str = "all"

    def combine(self, event, matched):
        text = " ".join(str(v) for k, v in event.items() if v and k != "is_attack").casefold()
        checks = [word.casefold() in text for word in self.keywords]
        if not checks:
            return bool(matched)
        keyword_hit = all(checks) if self.keyword_mode == "all" else any(checks)
        return keyword_hit and matched if self.condition == "and" else keyword_hit or matched

    def expression(self, params, minutes):
        clauses = [f"{KEYS[k]} = {{{k}:String}}" for k in self.group]
        for field, op, values in self.filters:
            refs = []
            for value in values:
                key = f"p{len(params)}"
                params[key] = value
                kind = "UInt32" if isinstance(value, int) else "String"
                refs.append(f"{{{key}:{kind}}}")
            if op == "in":
                clauses.append(f"{field} IN ({', '.join(refs)})")
            elif op == "length_gt":
                clauses.append(f"length({field}) > {refs[0]}")
            else:
                operator = "ILIKE" if op == "ilike" else "="
                clauses.append(f"{field} {operator} {refs[0]}")
        if self.sequence:
            stages = []
            for tactic in self.sequence:
                key = f"p{len(params)}"
                params[key] = tactic
                stages.append(f"({' AND '.join(clauses)}) AND mitre_tactic = {{{key}:String}}")
            return (f"windowFunnel({minutes * 60000}, 'strict_increase')(toUInt64(toUnixTimestamp64Milli(timestamp)), "
                    + ", ".join(stages) + f") = {len(stages)}")
        return METRICS[self.metric] + " AND ".join(clauses) + f") > {self.threshold}"


def compile_aggregate(detection):
    if set(detection) - {"keywords", "condition", "aggregate", "keyword_mode"}:
        raise ValueError("unexpected aggregate detection keys")
    spec = detection["aggregate"]
    if isinstance(spec, dict) and "sequence" in spec:
        stages = spec["sequence"]
        if (set(spec) != {"table", "group", "sequence"} or spec["table"] != "security_events"
                or spec["group"] != ["hostname"] or not isinstance(stages, list)
                or not 2 <= len(stages) <= 8 or not all(
                    isinstance(v, str) and re.fullmatch(r"[a-z_-]{1,48}", v) for v in stages)):
            raise ValueError("expected two to eight ordered host tactics")
        if set(detection) != {"aggregate"}:
            raise ValueError("sequences require a standalone aggregate")
        return Aggregate("security_events", ("hostname",), "sequence", 0, (), (), "and", tuple(stages))
    if not isinstance(spec, dict) or set(spec) != {"table", "group", "metric", "gt", "filters"}:
        raise ValueError("expected table, group, metric, gt and filters")
    table, group, metric, gt = (spec[k] for k in ("table", "group", "metric", "gt"))
    if table not in tuple(TABLES) or metric not in tuple(METRICS):
        raise ValueError("unknown table or metric")
    if group not in (["hostname"], ["source_ip"], ["hostname", "source_ip"]):
        raise ValueError("invalid grouping")
    if table == "security_events" and (metric != "count" or group != ["hostname"]):
        raise ValueError("unsupported security aggregate")
    if type(gt) is not int or not 0 <= gt < 2**63:
        raise ValueError("invalid threshold")
    if not isinstance(spec["filters"], dict) or len(spec["filters"]) > 8:
        raise ValueError("invalid filters")
    filters = []
    for name, value in spec["filters"].items():
        if not isinstance(name, str):
            raise ValueError("invalid filter name")
        field, _, op = name.partition("|")
        op = op or "eq"
        if field not in TABLES[table] or op not in ("eq", "in", "ilike", "length_gt"):
            raise ValueError(f"unsupported filter {name}")
        values = value if op == "in" else [value]
        if not isinstance(values, list) or not 1 <= len(values) <= 32:
            raise ValueError("invalid filter values")
        if op == "length_gt" or field == "dst_port":
            if (field == "dst_port" and op not in ("eq", "in")) or not all(
                    type(v) is int and 0 <= v <= 65535 for v in values):
                raise ValueError("invalid numeric filter")
        elif not all(isinstance(v, str) and 1 <= len(v) <= 256 for v in values):
            raise ValueError("invalid text filter")
        filters.append((field, op, tuple(values)))
    words = detection.get("keywords", [])
    if not isinstance(words, list) or len(words) > 64 or not all(
            isinstance(w, str) and 0 < len(w) <= 256 for w in words):
        raise ValueError("invalid keywords")
    condition = detection.get("condition", "and")
    if condition not in ("and", "or"):
        raise ValueError("invalid condition")
    mode = detection.get("keyword_mode", "all" if condition == "and" else "any")
    if mode not in ("any", "all"):
        raise ValueError("invalid keyword mode")
    return Aggregate(table, tuple(group), metric, gt, tuple(filters), tuple(words), condition,
                     keyword_mode=mode)


def queries(nodes, event, database, minutes):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", database) or not 1 <= minutes <= 1440:
        raise ValueError("invalid database or window")
    values = {}
    for key in KEYS:
        value = event.get(key)
        if isinstance(value, list) and value:
            value = value[0]
        if isinstance(value, str) and value not in ("", "unknown", "0.0.0.0") and len(value) <= 256:
            values[key] = value
    groups = defaultdict(list)
    for index, node in enumerate(nodes):
        if all(k in values for k in node.group):
            groups[node.table].append((index, node))
    for table, items in groups.items():
        for start in range(0, len(items), 32):
            batch = items[start:start + 32]
            keys = sorted({k for _, node in batch for k in node.group})
            params = {k: values[k] for k in keys}
            end = "now64(3)"
            if event.get("timestamp"):
                params["event_ts"] = str(event["timestamp"])[:64]
                end = "parseDateTime64BestEffort({event_ts:String}, 3, 'UTC')"
            expressions = ", ".join(node.expression(params, minutes) for _, node in batch)
            scope = " OR ".join(f"{KEYS[k]} = {{{k}:String}}" for k in keys)
            sql = (f"WITH {end} AS cutoff SELECT {expressions} FROM {database}.{table} "
                   f"WHERE timestamp BETWEEN cutoff - INTERVAL {minutes} MINUTE AND cutoff AND ({scope})")
            yield [idx for idx, _ in batch], sql, params
