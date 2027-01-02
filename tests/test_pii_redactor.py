"""Unit tests for scripts/ops/pii_redactor.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "ops"))

import pii_redactor  # noqa: E402


class PiiRedactorTests(unittest.TestCase):
    def test_masks_inline_pii_and_sensitive_keys(self) -> None:
        rec = {
            "user": "alice@example.com",
            "password": "secret-value",
            "msg": "Bearer eyJhbGciOiJIUzI1NiJ9.payload123 and ssn 123-45-6789",
        }
        out = pii_redactor.redact_record(rec)
        self.assertEqual(out["user"], "[REDACTED_EMAIL]")
        self.assertEqual(out["password"], "[REDACTED_SECRET]")
        self.assertIn("[REDACTED_BEARER_TOKEN]", out["msg"])
        self.assertIn("[REDACTED_SSN]", out["msg"])
        self.assertNotIn("alice@example.com", str(out))

    def test_hash_mode_is_deterministic_with_salt(self) -> None:
        a = pii_redactor.redact_string("bob@example.com", mode="hash", salt="tenant-1")
        b = pii_redactor.redact_string("bob@example.com", mode="hash", salt="tenant-1")
        c = pii_redactor.redact_string("bob@example.com", mode="hash", salt="tenant-2")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)


if __name__ == "__main__":
    unittest.main()
