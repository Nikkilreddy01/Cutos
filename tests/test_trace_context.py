"""Unit tests for agents/verifier/trace_context.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "verifier"))

import trace_context  # noqa: E402


class TraceContextTests(unittest.TestCase):
    def test_roundtrip_and_child_preserves_trace_id(self) -> None:
        parent = trace_context.new_trace_context()
        header = parent.to_header()
        parsed = trace_context.parse_traceparent(header)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.trace_id, parent.trace_id)

        child = trace_context.child_context(header)
        self.assertEqual(child.trace_id, parent.trace_id)
        self.assertNotEqual(child.span_id, parent.span_id)

    def test_rejects_zero_or_malformed_traceparent(self) -> None:
        self.assertIsNone(trace_context.parse_traceparent("invalid"))
        self.assertIsNone(
            trace_context.parse_traceparent(f"00-{'0'*32}-{'a'*16}-01")
        )
        fallback = trace_context.child_context("bad-header")
        self.assertEqual(len(fallback.trace_id), 32)


if __name__ == "__main__":
    unittest.main()
