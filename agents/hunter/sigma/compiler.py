"""Bounded Sigma subset for the normalized Hunter task, shared by replay and live scoring."""
from dataclasses import dataclass
import re

import re2

PROCESS_FIELDS = {"binary_path", "arguments", "parent_binary", "parent_cmdline", "original_filename", "cwd"}
FIELDS = PROCESS_FIELDS | {"message", "hostname", "source_ip", "user_id", "source_type", "mitre_tactic", "mitre_technique"}
IDENT = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]{0,63}")


@dataclass(frozen=True)
class Predicate:
    field: str
    expression: object

    def matches(self, event):
        return bool(self.expression.search(str(event.get(self.field) or "")))

    def sql(self, params):
        name = f"pattern{len(params)}"
        params[name] = self.expression.pattern
        return f"match({self.field}, {{{name}:String}})"


@dataclass(frozen=True)
class Boolean:
    operator: str
    nodes: tuple

    def matches(self, event):
        if self.operator == "not":
            return not self.nodes[0].matches(event)
        combine = all if self.operator == "and" else any
        return combine(node.matches(event) for node in self.nodes)

    def sql(self, params):
        if self.operator == "not":
            return f"(NOT {self.nodes[0].sql(params)})"
        return "(" + f" {self.operator.upper()} ".join(n.sql(params) for n in self.nodes) + ")"


def predicate(field, modifier, value):
    if field not in FIELDS or not isinstance(value, str) or not 0 < len(value) <= 256:
        raise ValueError("Unsupported Sigma field or value")
    if modifier == "re":
        pattern = value
    else:
        anchors = {"contains": ("", ""), "startswith": ("^", ""), "endswith": ("", "$"), "": ("^", "$")}
        if modifier not in anchors:
            raise ValueError("Unsupported field modifier")
        left, right = anchors[modifier]
        body = "".join({ "*": ".*", "?": "." }.get(c, re.escape(c)) for c in value)
        pattern = "(?is)" + left + body + right
    try:
        return Predicate(field, re2.compile(pattern))
    except re2.error as exc:
        raise ValueError("Invalid RE2 expression") from exc


def compile_detection(detection):
    if not isinstance(detection, dict) or not 2 <= len(detection) <= 33:
        raise ValueError("Expected a condition and 1 to 32 named selections")
    text = detection.get("condition")
    if not isinstance(text, str) or not 0 < len(text) <= 512:
        raise ValueError("Missing or overlong condition")
    selections = {}
    budget = 64
    for name, fields in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str) or not IDENT.fullmatch(name) or name in {"or", "and", "not", "all", "them"}:
            raise ValueError("Invalid selection name")
        if not fields or not isinstance(fields, dict):
            raise ValueError("Expected a nonempty field map")
        clauses = []
        for key, values in fields.items():
            if not isinstance(key, str):
                raise ValueError("Invalid field name")
            field, _, modifier = key.partition("|")
            values = values if isinstance(values, list) else [values]
            budget -= len(values)
            if not values or budget < 0:
                raise ValueError("Expected 1 to 64 predicates across selections")
            combine = "and" if modifier.endswith("|all") else "or"
            clauses.append(Boolean(combine, tuple(predicate(field, modifier.removesuffix("|all"), v) for v in values)))
        selections[name] = Boolean("and", tuple(clauses))

    tokens = text.replace("(", " ( ").replace(")", " ) ").split()
    if len(tokens) > 80:
        raise ValueError("Condition is too long")
    expanded = 0

    def take():
        if not tokens:
            raise ValueError("Incomplete condition")
        return tokens.pop(0)

    def primary():
        nonlocal expanded
        name = take()
        if name == "not":
            return Boolean("not", (primary(),))
        if name == "(":
            node = parse("or")
            if take() != ")":
                raise ValueError("Unclosed group")
            return node
        if name in {"1", "all"} and take() == "of":
            glob = take()
            if glob == "them":
                found = tuple(selections.values())
            elif glob.endswith("*") and IDENT.fullmatch(glob[:-1]):
                found = tuple(v for k, v in selections.items() if k.startswith(glob[:-1]))
            else:
                raise ValueError("Expected 'them' or a selection prefix")
            expanded += len(found)
            if found and expanded <= 64:
                return Boolean("or" if name == "1" else "and", found)
        elif name in selections:
            expanded += 1
            if expanded <= 64:
                return selections[name]
        raise ValueError("Unknown or excessive selection references")

    def parse(operator):
        child = primary if operator == "and" else lambda: parse("and")
        nodes = [child()]
        while tokens and tokens[0] == operator:
            take()
            nodes.append(child())
        return Boolean(operator, tuple(nodes)) if len(nodes) > 1 else nodes[0]

    result = parse("or")
    if tokens:
        raise ValueError("Trailing tokens in condition")
    return result


def evaluate_batch(nodes, event, client):
    """Evaluate on one bound row, avoiding a table scan or a round trip per selection."""
    params = {k: str(event.get(k) or "") for k in sorted(FIELDS)}
    fields = ", ".join(f"{{{k}:String}} AS {k}" for k in params)
    expressions = ", ".join(node.sql(params) for node in nodes)
    sql = f"SELECT {expressions} FROM (SELECT {fields})"
    return client.query(sql, parameters=params, settings={"max_execution_time": 2}).result_rows[0]
