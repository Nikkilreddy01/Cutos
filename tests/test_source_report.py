import json
import tempfile
import unittest

from chdb.session import Session
from scripts.ops.check_sources import MISSING, RULES, FEEDS, SOURCES, STORAGE, report


class ReportTests(unittest.TestCase):
    def test_rule_dedup_drift_and_feed_yield(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Session(tmp)
            try:
                db.query("""
                    CREATE TABLE triage_scores(event_id String, hostname String, source_type String,
                        source_ip String, timestamp DateTime, action String, mitre_tactic String) ENGINE=Memory;
                    INSERT INTO triage_scores SELECT toString(number),'test','fixture','192.0.2.3',
                        now()-INTERVAL 90 MINUTE,'discard','old' FROM numbers(25);
                    INSERT INTO triage_scores VALUES ('trigger','test','fixture','192.0.2.2',now(),'escalate','new');
                    CREATE TABLE raw_logs(event_id String, timestamp DateTime, source String, message String) ENGINE=Memory;
                    INSERT INTO raw_logs VALUES ('trigger',now(),'sensor','test');
                    CREATE TABLE feedback_labels(event_id String, timestamp DateTime, label String) ENGINE=Memory;
                    INSERT INTO feedback_labels VALUES ('trigger',now(),'true_positive');
                    CREATE TABLE hunter_investigations(alert_id String, started_at DateTime, evidence_json String) ENGINE=Memory;
                    INSERT INTO hunter_investigations SELECT 'trigger',now(),'{"sigma_hits":[{"rule_id":"fixture"}]}' FROM numbers(2);
                    CREATE TABLE ioc_cache(source String, ioc_value String, first_seen DateTime, expires_at DateTime, ioc_type String) ENGINE=Memory;
                    INSERT INTO ioc_cache VALUES ('intel','192.0.2.2',now()-60,now()+60,'ip');
                """)
                def rows(q):
                    return json.loads(str(db.query(q,"JSON")))["data"]
                self.assertEqual(rows(MISSING)[0]["warning"],"missing_category")
                self.assertEqual(int(rows(RULES)[0]["alerts_24h"]),1)
                self.assertEqual(rows(FEEDS)[0]["labeled_tp_rate"],1)
                self.assertEqual(int(rows(SOURCES)[0]["escalations"]),1)
                self.assertIsInstance(rows(STORAGE),list)
            finally:
                db.close()

    def test_reject_invalid_price(self):
        with self.assertRaises(ValueError):
            report(None, float("nan"))
