"""Unit tests for scripts/ops/rule_pack.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import rule_pack  # noqa: E402


class RulePackTests(unittest.TestCase):
    def test_build_verify_and_detect_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "a.yml").write_text("id: a\ntitle: Rule A\n", encoding="utf-8")
            (d / "b.yml").write_text("id: b\ntitle: Rule B\n", encoding="utf-8")
            manifest = rule_pack.build_manifest(d, version="2027.01.1")
            self.assertEqual(manifest["file_count"], 2)
            self.assertEqual(rule_pack.verify_manifest(d, manifest), [])

            (d / "a.yml").write_text("id: a\ntitle: TAMPERED\n", encoding="utf-8")
            errors = rule_pack.verify_manifest(d, manifest)
            self.assertTrue(any("Digest mismatch" in e for e in errors))

    def test_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bad = {"files": {"../etc/passwd": "0" * 64}}
            errors = rule_pack.verify_manifest(d, bad)
            self.assertTrue(any("traversal" in e.lower() for e in errors))

    def test_diff_and_override_preservation(self) -> None:
        old = {"files": {"a.yml": "1", "b.yml": "2"}}
        new = {"files": {"a.yml": "1", "b.yml": "9", "c.yml": "3"}}
        delta = rule_pack.diff_manifests(old, new)
        self.assertEqual(delta, {"added": ["c.yml"], "removed": [], "modified": ["b.yml"]})

        merged = rule_pack.merge_overrides(
            [{"id": "r1", "severity": "medium", "title": "Updated upstream title"}],
            {"r1": {"enabled": False, "severity": "high", "note": "noisy on CI"}},
        )
        self.assertEqual(merged[0]["title"], "Updated upstream title")
        self.assertFalse(merged[0]["enabled"])
        self.assertEqual(merged[0]["severity"], "high")
        self.assertTrue(merged[0]["overridden"])


if __name__ == "__main__":
    unittest.main()
