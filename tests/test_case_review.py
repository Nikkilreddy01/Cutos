import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4


class ReviewTests(unittest.IsolatedAsyncioTestCase):
    async def test_exceptions_and_missing_citations(self):
        path = str(Path(__file__).resolve().parents[1] / "agents/verifier")
        with patch.dict(sys.modules), patch.object(sys, "path", [path, *sys.path]):
            from verification.case_review import review, needs_review
            from verification.timeline_builder import build
            from models import EvidenceResult, FPResult, IOCResult
            from trace_context import new_trace_context
            ch = Mock()
            event = str(uuid4())
            payload = {"alert_id": event, "traceparent": new_trace_context().to_header(),
                       "hostname": "fixture", "started_at": "2027-01-01T00:00:00Z"}
            args = (ch, payload, FPResult(), EvidenceResult(), IOCResult())
            rows = SimpleNamespace(result_rows=[("raw_logs", event)])
            empty = SimpleNamespace(result_rows=[])
            ch.query.side_effect = [empty, rows, SimpleNamespace(result_rows=[("host", "fixture")]), rows]
            self.assertFalse(needs_review(await review(*args)))
            self.assertTrue(needs_review(await review(*args)))
            with patch("verification.case_review.asyncio.sleep") as sleep:
                ch.query.side_effect = [empty, empty, empty, empty, rows]
                self.assertFalse(needs_review(await review(*args)))
                self.assertEqual(sleep.await_count, 4)
                self.assertLessEqual(sum(c.args[0] for c in sleep.await_args_list), 3)
                ch.query.side_effect = [empty] * 5
                self.assertIn("trigger_row", (await review(*args))["missing"])
            payload.pop("traceparent")
            self.assertTrue(needs_review(await review(*args)))
            ch.reset_mock()
            ch.query.side_effect = [empty, empty]
            await build(ch, payload)
            self.assertEqual(ch.query.call_count, 2)
            for call in ch.query.call_args_list:
                self.assertNotIn("fixture", call.args[0])
                self.assertNotIn("ip_address", call.args[0])
