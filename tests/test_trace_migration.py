"""Exercise the trace migration twice on embedded, single-node ClickHouse."""
from pathlib import Path
import tempfile
import unittest

from chdb.session import Session


class TraceMigrationTests(unittest.TestCase):
    def test_existing_rows_and_clock_skew(self):
        migration = (Path(__file__).resolve().parents[1] / "clickhouse/trace_migration.sql").read_text()
        with tempfile.TemporaryDirectory() as temp:
            db = Session(temp)
            try:
                db.query("CREATE DATABASE clif_logs")
                for name in ("raw_logs", "security_events", "network_events", "process_events",
                             "triage_scores", "hunter_investigations", "verifier_results"):
                    db.query(f"CREATE TABLE clif_logs.{name} (alert_id String, completed_at Nullable(DateTime64(3))) ENGINE=MergeTree ORDER BY alert_id")
                db.query("INSERT INTO clif_logs.verifier_results VALUES ('old', now64())")
                for _ in range(2):
                    db.query(migration.replace(" ON CLUSTER 'clif_cluster'", ""))
                db.query("""
                    INSERT INTO clif_logs.verifier_results (alert_id, completed_at, trace_id, ingest_ms)
                    VALUES ('good', fromUnixTimestamp64Milli(1741513180440), 'a', 1741513180000),
                           ('future', fromUnixTimestamp64Milli(1741513180440), 'b', 1741513181440),
                           ('pending', NULL, 'c', 1741513180000)
                """)
                result = db.query("SELECT count(), quantiles(0.5,0.95,0.99)(latency_ms) FROM clif_logs.ingest_to_verdict", "TSV")
                self.assertEqual(str(result).strip(), "1\t[440,440,440]")
            finally:
                db.close()
