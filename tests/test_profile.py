import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from chdb.session import Session
from connectors.profile import profile


class ProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.sample = Path(tmp.name) / "sample"

    def test_offline_cli_and_view(self):
        self.sample.write_text(json.dumps({
            "status_code": 200, "email": "private@example.test", "secret": "private",
            "unexpected') FROM private --": ["private"], "latency_ms": 12,
        }) + '\n{"status_code":204,"latency_ms":"private"}\n')
        out = subprocess.check_output([sys.executable, "-m", "connectors.collect", "profile",
                                       str(self.sample)], text=True)
        self.assertNotIn("private", out)
        proposal = json.loads(out)
        self.assertTrue(proposal["requires_review"])
        self.assertEqual(sum(f["sensitive_name"] for f in proposal["fields"]), 2)
        self.assertNotIn("latency_ms", proposal["vrl"])
        self.assertIn("projected.status_code", proposal["vrl"])
        db = Session(str(self.sample.parent / "db"))
        try:
            db.query("""
                CREATE DATABASE clif_logs;
                CREATE TABLE clif_logs.raw_logs (timestamp DateTime64(3), event_id UUID,
                  source String, metadata Map(String,String)) ENGINE=Memory;
            """)
            db.query(proposal["materialized_view"])
            db.query("""
                INSERT INTO clif_logs.raw_logs SELECT now64(), generateUUIDv4(),
                    'reviewed_profile', map('status_code','200');
                INSERT INTO clif_logs.raw_logs SELECT now64(), generateUUIDv4(),
                    'unrelated', map('status_code','500');
            """)
            self.assertEqual(str(db.query("SELECT status_code FROM clif_logs.reviewed_profile_mv", "TSV")).strip(), "200")
        finally:
            db.close()

    def test_restricted_projections(self):
        for fmt, text, key in [
            ("csv", "status_code,password\n201,private\n", "status_code"),
            ("syslog", "<165>private\n", "syslog_priority"),
        ]:
            self.sample.write_text(text)
            result = profile(self.sample, fmt)
            self.assertIn(key, result["materialized_view"])
            self.assertNotIn("private", json.dumps(result))
        self.sample.write_text('{"bytes_sent":-1,"password":"private"}\n')
        self.assertIsNone(profile(self.sample, "jsonl")["materialized_view"])

    def test_caps_duplicates_and_invalid_samples(self):
        for fmt, text in [
            ("jsonl", '{"private":1,"private":2}'),
            ("jsonl", "x" * 66000),
            ("jsonl", "\n".join(json.dumps({str(i): i}) for i in range(65))),
            ("csv", "private,private\n1,2\n"),
            ("syslog", "<192>private"),
        ]:
            self.sample.write_text(text)
            with self.assertRaises(ValueError) as error:
                profile(self.sample, fmt)
            self.assertNotIn("private", str(error.exception))
