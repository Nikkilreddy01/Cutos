#!/usr/bin/env python3
"""
Versioned, SHA-256 verified rule-pack manager separating upstream Sigma rules
from local customer overrides so weekly rule updates never wipe local tuning.

Commands:
    manifest --pack-dir <dir> --output <manifest.json>
    verify   --pack-dir <dir> --manifest <manifest.json>
    diff     --old-manifest <a.json> --new-manifest <b.json>
    merge    --pack-file <community.jsonl> --overrides <overrides.json>
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(pack_dir: Path, *, version: str = "1.0.0") -> dict[str, Any]:
    if not pack_dir.exists():
        raise FileNotFoundError(f"Rule pack directory not found: {pack_dir}")
    files: dict[str, str] = {}
    for path in sorted(p for p in pack_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yml", ".yaml", ".jsonl")):
        rel = path.relative_to(pack_dir).as_posix()
        files[rel] = sha256_file(path)
    root_hash = hashlib.sha256(
        json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "version": version,
        "file_count": len(files),
        "ruleset_digest": root_hash,
        "files": files,
    }


def verify_manifest(pack_dir: Path, manifest: dict[str, Any]) -> list[str]:
    expected = manifest.get("files")
    if not isinstance(expected, dict):
        return ["Invalid manifest: 'files' mapping required"]
    errors: list[str] = []
    actual: dict[str, str] = {}
    for rel, exp_hash in sorted(expected.items()):
        target = (pack_dir / rel).resolve()
        try:
            target.relative_to(pack_dir.resolve())
        except ValueError:
            errors.append(f"Path traversal rejected: {rel}")
            continue
        if not target.is_file():
            errors.append(f"Missing pack file: {rel}")
            continue
        got_hash = sha256_file(target)
        actual[rel] = got_hash
        if got_hash != exp_hash:
            errors.append(f"Digest mismatch for {rel}: expected {exp_hash[:12]}, got {got_hash[:12]}")
    computed_root = hashlib.sha256(
        json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if manifest.get("ruleset_digest") and manifest["ruleset_digest"] != computed_root:
        errors.append("Manifest root ruleset_digest does not match file hashes")
    return errors


def diff_manifests(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[str]]:
    old_files: dict[str, str] = dict(old.get("files") or {})
    new_files: dict[str, str] = dict(new.get("files") or {})
    added = sorted(k for k in new_files if k not in old_files)
    removed = sorted(k for k in old_files if k not in new_files)
    modified = sorted(k for k in new_files if k in old_files and old_files[k] != new_files[k])
    return {"added": added, "removed": removed, "modified": modified}


def _canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: dict[str, Any], secret: str) -> dict[str, Any]:
    """Attach an HMAC-SHA256 signature for symmetric pack verification.

    Note: for public third-party distribution, pair this with Cosign/Ed25519 release signing.
    """
    if not secret or len(secret) < 16:
        raise ValueError("signing secret must be at least 16 characters")
    signed = dict(manifest)
    digest = hmac.new(secret.encode("utf-8"), _canonical_manifest_bytes(signed), hashlib.sha256).hexdigest()
    signed["signature"] = {"algorithm": "hmac-sha256", "value": digest}
    return signed


def verify_manifest_signature(manifest: dict[str, Any], secret: str) -> bool:
    """Verify HMAC-SHA256 manifest signature using constant-time comparison."""
    if not secret or len(secret) < 16:
        return False
    sig = manifest.get("signature")
    if not isinstance(sig, dict) or sig.get("algorithm") != "hmac-sha256":
        return False
    value = sig.get("value")
    if not isinstance(value, str) or len(value) != 64:
        return False
    expected = hmac.new(secret.encode("utf-8"), _canonical_manifest_bytes(manifest), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, value)


def merge_overrides(
    rules: list[dict[str, Any]],
    overrides: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Overlay local overrides without modifying upstream rule definitions."""
    valid_severities = {"informational", "low", "medium", "high", "critical"}
    merged: list[dict[str, Any]] = []
    for rule in rules:
        rid = str(rule.get("id", ""))
        item = dict(rule)
        ov = overrides.get(rid)
        if isinstance(ov, dict):
            if isinstance(ov.get("enabled"), bool):
                item["enabled"] = ov["enabled"]
            sev = ov.get("severity")
            if isinstance(sev, str) and sev.lower() in valid_severities:
                item["severity"] = sev.lower()
            if isinstance(ov.get("exceptions"), list):
                item["exceptions"] = [str(e) for e in ov["exceptions"][:50]]
            if isinstance(ov.get("note"), str):
                item["override_note"] = ov["note"][:300]
            item["overridden"] = True
        else:
            item.setdefault("enabled", True)
            item["overridden"] = False
        merged.append(item)
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage versioned Cutos rule packs.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_man = sub.add_parser("manifest")
    p_man.add_argument("--pack-dir", type=Path, required=True)
    p_man.add_argument("--version", default="1.0.0")
    p_man.add_argument("--output", type=Path)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--pack-dir", type=Path, required=True)
    p_ver.add_argument("--manifest", type=Path, required=True)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("--old-manifest", type=Path, required=True)
    p_diff.add_argument("--new-manifest", type=Path, required=True)

    args = parser.parse_args()
    if args.cmd == "manifest":
        man = build_manifest(args.pack_dir, version=args.version)
        text = json.dumps(man, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
        print(text, end="")
        return 0
    if args.cmd == "verify":
        errors = verify_manifest(args.pack_dir, json.loads(args.manifest.read_text(encoding="utf-8")))
        if errors:
            for err in errors:
                print(f"ERROR: {err}")
            return 1
        print("OK: rule pack verified")
        return 0
    old = json.loads(args.old_manifest.read_text(encoding="utf-8"))
    new = json.loads(args.new_manifest.read_text(encoding="utf-8"))
    print(json.dumps(diff_manifests(old, new), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
