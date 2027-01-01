#!/usr/bin/env python3
"""
Scan tracked repository files for common accidental secret leaks.

Reports only file path, line number, and rule name — never prints matched values.
"""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b")),
    ("openai_or_api_sk_token", re.compile(r"\bsk-[0-9A-Za-z_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

_K8S_SECRET_KV_RE = re.compile(r"^\s+([A-Za-z0-9_.-]*(?:PASSWORD|SECRET|TOKEN|API_KEY)[A-Za-z0-9_.-]*):\s*(.+)$")
_PLACEHOLDER_MARKERS = ("replace_me", "changeme", "change_me", "example", "placeholder", "<", "$")


def scan_text(text: str, rel_path: str) -> list[str]:
    """Return finding descriptions (never secret values) for a text file."""
    findings: list[str] = []
    is_k8s_secret = rel_path.startswith("k8s/") and "secret" in rel_path.lower()

    for line_no, line in enumerate(text.splitlines(), 1):
        for rule_name, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(f"{rel_path}:{line_no}: {rule_name}")

        if is_k8s_secret:
            match = _K8S_SECRET_KV_RE.match(line)
            if match:
                key, raw_val = match.group(1), match.group(2).strip().strip("'\"")
                lowered = raw_val.lower()
                if raw_val and not any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
                    findings.append(f"{rel_path}:{line_no}: k8s_hardcoded_{key.lower()}")

    return findings


def list_tracked_files(repo_root: Path) -> list[str]:
    out = subprocess.check_output(["git", "-C", str(repo_root), "ls-files", "--cached", "--others", "--exclude-standard"], text=True)
    return [line.strip() for line in out.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan tracked and unignored files for accidental secrets.")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    args = parser.parse_args()

    findings: list[str] = []
    for rel in list_tracked_files(args.repo_root):
        path = args.repo_root / rel
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        if path.suffix.lower() in {".pkl", ".onnx", ".cbm", ".npz", ".npy", ".png", ".jpg", ".ico", ".exe"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(text, rel))

    if findings:
        for item in findings:
            print(f"FINDING: {item}")
        return 1

    print("OK: no configured patterns matched in scanned files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
