"""Read-only single-run viewer. Only the bounded replay worker can contact Vector."""
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from replay import SCENARIO, database, replay, measure
from topics import wait_for_readers
from verify_chain_of_custody import bundle_root

ROOT = Path(__file__).resolve().parent
state = {"status": "Waiting for local services", "records": []}
QUERY = """
SELECT r.trace_id AS trace, toString(r.event_id) AS event_id, toString(r.timestamp) AS time,
       r.message AS message, t.adjusted_score AS score, t.model_version AS model,
       t.shap_top_features AS features, h.finding_type AS hypothesis,
       toString(h.investigation_id) AS investigation_id,
       v.verdict AS verdict, v.confidence AS confidence, v.evidence_json AS evidence
FROM (SELECT * FROM raw_logs WHERE source={run:String} AND message IN {messages:Array(String)}) AS r
ANY LEFT JOIN triage_scores AS t USING trace_id
ANY LEFT JOIN hunter_investigations AS h USING trace_id
ANY LEFT JOIN verifier_results AS v ON v.trace_id=r.trace_id AND v.investigation_id=h.investigation_id
ORDER BY r.timestamp, r.event_id LIMIT 4
"""


def run():
    global state
    try:
        wait_for_readers()
        for _ in range(30):
            try:
                with socket.create_connection((os.getenv("VECTOR_HOST", "127.0.0.1"),
                                               int(os.getenv("VECTOR_PORT", 9514))), timeout=1):
                    break
            except OSError:
                time.sleep(1)
        else:
            raise TimeoutError("Vector did not accept a connection")
        client = database()
        plan = json.loads(Path(os.getenv("PLAN_FILE", ROOT / "plan.json")).read_text())
        identity = replay(0)
        for _ in range(240):
            stats = measure(client, identity)
            records = list(client.query(QUERY, parameters={"run": identity, "messages": list(SCENARIO)},
                                        settings={"join_use_nulls": 1}).named_results())
            records.sort(key=lambda row: SCENARIO.index(row["message"]))
            for record in records:
                for field in ("features", "evidence"):
                    record[field] = json.loads(record[field] or "{}")
                record["dry_run"] = plan
            complete = len(records) == stats["investigated"] == stats["reviewed"] == stats["cited"] == stats["completed"] == 4 and all(
                row["verdict"] and row["hypothesis"] and row["model"] for row in records)
            state = dict(status="Replay complete" if complete else "Processing", run=identity,
                         records=records, stats=stats, digest=bundle_root(records) if complete else "")
            if complete:
                print(f"Export root for {identity}: {state['digest']}", flush=True)
                return
            time.sleep(0.5)
        raise TimeoutError("Missing evidence")
    except Exception:
        state = dict(state, status="Replay failed. Check viewer logs.")
        raise


class View(BaseHTTPRequestHandler):
    def do_GET(self):
        snapshot = state
        if self.path == "/":
            body = (ROOT / "index.html").read_bytes()
        elif self.path == "/state":
            body = json.dumps(snapshot).encode()
        elif self.path == "/incident.json" and snapshot.get("digest"):
            body = json.dumps(snapshot["records"]).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8" if self.path == "/" else "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with HTTPServer((os.getenv("VIEWER_BIND", "127.0.0.1"), 8790), View) as server:
        threading.Thread(target=run, daemon=True).start()
        server.serve_forever()
