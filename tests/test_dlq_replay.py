import sqlite3
import unittest
from unittest.mock import Mock
from scripts.ops.replay_dlq import corrected_event, replay


class ReplayTests(unittest.TestCase):
    def test_reject_forged_fields_and_downstream(self):
        with self.assertRaises(ValueError):
            corrected_event({"message":"test","traceparent":"forged"})
        record=Mock()
        record.topic.return_value="hunter-results-dlq"
        with self.assertRaises(ValueError):
            replay(None,None,record,{},True,"test")

    def test_ack_before_checkpoint(self):
        record=Mock()
        record.topic.return_value="dead-letter"
        record.partition.return_value=0
        record.offset.return_value=4
        record.value.return_value=b'{"source_topic":"raw-logs"}'
        producer=Mock()
        producer.flush.side_effect=[1,0]
        with sqlite3.connect(":memory:") as db:
            def submit(apply):
                return replay(db,producer,record,{"message":"fixed","source":"host","timestamp":"2026-01-01T00:00:00Z"},apply,"local")[0]
            self.assertEqual(submit(False),"preview")
            producer.produce.assert_not_called()
            with self.assertRaises(RuntimeError):
                submit(True)
            self.assertEqual(submit(True),"sent")
            self.assertEqual(submit(True),"already_sent")
            self.assertEqual(producer.produce.call_count,2)
