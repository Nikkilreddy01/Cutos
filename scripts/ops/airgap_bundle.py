"""Air-gapped offline bundle manifest generator & SHA-256 verifier."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_airgap_manifest(bundle_dir: Path, *, images: list[str], bundle_version: str = "1.0.0") -> dict[str, Any]:
    if not bundle_dir.exists():
        raise FileNotFoundError(f"bundle directory missing: {bundle_dir}")
    artifacts: dict[str, dict[str, Any]] = {}
    for file_path in sorted(p for p in bundle_dir.rglob("*") if p.is_file() and p.name != "airgap-manifest.json"):
        rel = file_path.relative_to(bundle_dir).as_posix()
        artifacts[rel] = {"sha256": _sha256(file_path), "bytes": file_path.stat().st_size}
    return {
        "bundle_version": bundle_version,
        "images": sorted(set(images)),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }


def verify_airgap_bundle(bundle_dir: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        return ["Invalid manifest: missing artifacts map"]
    for rel, meta in sorted(artifacts.items()):
        target = (bundle_dir / rel).resolve()
        try:
            target.relative_to(bundle_dir.resolve())
        except ValueError:
            errors.append(f"Path traversal rejected: {rel}")
            continue
        if not target.is_file():
            errors.append(f"Missing artifact: {rel}")
            continue
        got = _sha256(target)
        if got != meta.get("sha256"):
            errors.append(f"Checksum mismatch for {rel}")
    return errors
