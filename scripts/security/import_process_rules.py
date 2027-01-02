"""Build the review pack from a pinned local SigmaHQ checkout."""
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agents.hunter.sigma.compiler import compile_detection

REV = "86223ef5ee00a64404d07253280f726a5ec75d73"
FIELDS = dict(Image="binary_path", CommandLine="arguments", ParentImage="parent_binary",
              ParentCommandLine="parent_cmdline", OriginalFileName="original_filename",
              CurrentDirectory="cwd")
LEVEL = ["critical", "high", "medium"]


def adapt(rule, path):
    if (rule["level"] not in LEVEL or rule["status"] not in ("stable", "test")
            or rule["logsource"].get("category") != "process_creation"
            or rule["logsource"].get("product") != "windows" or not rule["author"]):
        raise ValueError()
    tags = [tag for tag in rule["tags"] if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", tag)]
    if not tags:
        raise ValueError()
    detection = {}
    for name, fields in rule["detection"].items():
        if name == "condition":
            detection[name] = fields
            continue
        if not isinstance(fields, dict):
            raise ValueError()
        converted = {}
        for key, value in fields.items():
            field, sep, modifier = key.partition("|")
            if "re" in modifier or any(
                    not isinstance(v, str) or "%" in v or "\\*" in v or "\\?" in v
                    for v in (value if isinstance(value, list) else [value])):
                raise ValueError()
            converted[FIELDS[field] + sep + modifier] = value
        detection[name] = converted
    compile_detection(detection)
    return dict(id=rule["id"], title=rule["title"], author=rule["author"], tags=tags,
                severity=rule["level"], category="windows_process", status="review",
                source=f"https://github.com/SigmaHQ/sigma/blob/{REV}/{path}",
                license="DRL-1.1", detection=detection)


def main(repo):
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() != REV:
        raise SystemExit("Unexpected Sigma revision")
    rules = []
    for path in sorted((repo / "rules/windows/process_creation").glob("*.yml")):
        try:
            rules.append(adapt(yaml.safe_load(path.read_bytes()), path.relative_to(repo)))
        except (KeyError, ValueError, TypeError):
            continue
    rules.sort(key=lambda rule: (LEVEL.index(rule["severity"]), rule["id"]))
    print(len(rules), [sum(r["severity"] == level for r in rules) for level in LEVEL])
    if len(rules) < 200:
        raise SystemExit("Too few compatible rules")
    target = ROOT / "agents/hunter/sigma/community.jsonl"
    target.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rules[:200]))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
