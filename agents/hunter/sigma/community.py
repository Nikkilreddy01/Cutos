"""Opt-in Windows process detections from SigmaHQ under DRL-1.1."""
import json
from pathlib import Path
from .compiler import compile_detection

PACK = Path(__file__).with_name("community.jsonl")


def load_pack(ids):
    selected = set(ids)
    if not selected:
        return []
    rules = []
    for line in PACK.read_text().splitlines():
        rule = json.loads(line)
        if rule["id"] in selected:
            if not rule["author"] or rule["license"] != "DRL-1.1":
                raise ValueError("Missing Sigma attribution")
            selected.remove(rule["id"])
            rule["title"] += " — " + rule["author"] + " (SigmaHQ)"
            rule["_ast"] = compile_detection(rule["detection"])
            rule["_community"] = True
            rule["_source"] = line
            rules.append(rule)
    if selected:
        raise ValueError("Unknown community rule ID")
    return rules
