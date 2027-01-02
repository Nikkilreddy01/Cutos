import json
from io import BytesIO
from scripts.ops.schema_proposal import propose
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import urllib.error

import chdb

from scripts.ops.collect_exports import CATEGORY, collect, normalize
from scripts.ops.control_drift import query, evaluate
from scripts.ops.flight_recorder import Recorder
from scripts.security import poll_stix_feed as feeds
from scripts.security.backtest_sigma import backtest_rule


class PhaseOne(unittest.TestCase):
    def test_profile_is_bounded_and_redacted(self):
        row = {"email": "test@example.org", "n": 1, "bad'": 1, **{f"x{i}": i for i in range(40)}}
        proposal = propose(BytesIO(json.dumps(row).encode()), "json")
        self.assertEqual(len(proposal["types"]), 32)
        self.assertNotIn("bad'", proposal["ddl"])
        self.assertNotIn("test@example.org", str(proposal))
        self.assertIn("email", proposal["masked"])
        self.assertIn("is_integer", proposal["vrl"])
        self.assertIn("message", propose(BytesIO(b"<34>private"), "syslog")["masked"])
        self.assertIn("user", propose(BytesIO(b"user,n\na,3"), "csv")["masked"])

    def test_export_projection(self):
        for source, field in CATEGORY.items():
            row = normalize(source, {field: "login", "email": "private@example.com"}, "test")
            self.assertEqual(row["metadata"]["category"], "login")
            self.assertNotIn("private", json.dumps(row))
        row = normalize("suricata", {"event_type": "tls", "tls": {"ja4": "abc_12"}}, "test")
        self.assertEqual(row["metadata"]["ja4"], "abc_12")
        with self.assertRaises(ValueError):
            normalize("k8s", {"verb": ["get"]}, "test")

    def test_checkpoint_and_repair(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "events"
            state = Path(tmp) / "state"
            path.write_bytes(b'{"verb":"get"}\n{"verb":"put"}')
            producer = Mock()
            producer.flush.return_value = 1
            with path.open("rb") as stream:
                with self.assertRaises(RuntimeError):
                    collect(stream, "k8s", state, producer)
                producer.flush.return_value = 0
                producer.produce.side_effect = lambda *a, **kw: kw["on_delivery"](None, None)
                self.assertEqual(collect(stream, "k8s", state, producer), 1)
            with path.open("ab") as out:
                out.write(b"\n")
            with path.open("rb") as stream:
                self.assertEqual(collect(stream, "k8s", state, producer), 1)
                self.assertEqual(collect(stream, "k8s", state, producer), 0)
                self.assertEqual(collect(stream, "raw-logs-dlq", state, producer), 2)
                args, kw = producer.produce.call_args
                self.assertEqual(args[0], "raw-logs")
                self.assertEqual(kw["value"], b'{"verb":"put"}')
            path.write_bytes(b'{}\n')
            with path.open("rb") as stream, self.assertRaises(ValueError):
                collect(stream, "k8s", state, producer)

    def test_separate_trigger_and_expiry(self):
        recorder = Recorder("host")
        trigger = b'{"hostname":"host","final_score":0.95}'
        self.assertEqual(recorder.accept(trigger, False, 0), [])
        recorder.accept(b'{"pid":1}', False, 59)
        self.assertFalse(recorder.accept(trigger.replace(b"host\"", b"peer\""), True, 59))
        self.assertEqual(recorder.accept(trigger, True, 60), [b'{"pid":1}'])
        self.assertFalse(recorder.accept(trigger, True, 60))
        tiny = Recorder("host", budget=2)
        tiny.accept(b"{}", False, 0)
        tiny.accept(b"{}", False, 1)
        self.assertEqual(tiny.accept(trigger, True, 2), [b"{}"])

    def test_monitor_query_and_alerts(self):
        controls = json.loads(Path("connectors/controls.example.json").read_text())
        controls[0]["rule"] = "disabled"
        sql = query(controls).replace("clif_logs.raw_logs", """(
          SELECT 'sysmon' AS source, map('category','2') AS metadata,
                 'file' AS message, now() AS timestamp)""")
        rows = [json.loads(line) for line in str(chdb.query(sql, "JSONEachRow")).splitlines()]
        self.assertEqual(int(rows[0]["message_bytes"]), 4)
        alerts = evaluate(controls, rows, [{"id": "disabled", "status": "disabled"}])
        self.assertEqual([a["reason"] for a in alerts],
                         ["missing_category", "rule_missing_or_disabled", "silent_source"])
        controls[0]["source"] = "x' OR 1"
        with self.assertRaises(ValueError):
            query(controls)

    def test_feed_retry_and_conditional_request(self):
        cursor = {"etag": "abc"}
        unchanged = urllib.error.HTTPError("https://example.org", 304, "", {}, None)
        with patch.object(feeds.urllib.request, "build_opener") as opener, patch.object(feeds.time, "sleep") as sleep:
            send = opener.return_value.open
            send.side_effect = [TimeoutError(), unchanged]
            self.assertIsNone(feeds.fetch_bundle("https://example.org", cursor=cursor))
            self.assertEqual(send.call_args.args[0].get_header("If-none-match"), "abc")
            sleep.assert_called_once_with(1)
            with self.assertRaises(ValueError):
                feeds.fetch_bundle("http://example.org", token="fixture")

    def test_labels_are_not_features(self):
        with TemporaryDirectory() as tmp:
            rule, events = Path(tmp) / "rule", Path(tmp) / "events"
            rule.write_text("detection: {keywords: [is_attack]}")
            events.write_text('{"is_attack":false}\n{}')
            result = backtest_rule(rule, events)
            self.assertEqual(result["matched_events"], 0)
            self.assertEqual(result["metrics"]["labeled_events"], 1)
            events.write_text('{"is_attack":"false"}')
            with self.assertRaises(ValueError):
                backtest_rule(rule, events)

    def test_noise_uses_latest_feedback_and_deduplicates_alerts(self):
        from chdb.session import Session
        from scripts.ops.control_drift import NOISE_QUERY, noise_report
        with Session() as db:
            db.query("CREATE DATABASE clif_logs")
            db.query("""CREATE TABLE clif_logs.hunter_investigations ENGINE=Memory AS
                SELECT number % 12 AS alert_id, now() - INTERVAL 5 MINUTE -
                toIntervalDay(if(alert_id < 5, 0, alert_id - 4)) AS started_at,
                '{"sigma_hits":[{"rule_id":"example"}]}' AS evidence_json FROM numbers(24)""")
            db.query("""CREATE TABLE clif_logs.feedback_labels ENGINE=Memory AS
                SELECT toUInt64(2) AS event_id, number AS feedback_id,
                now() - INTERVAL 1 MINUTE AS timestamp,
                if(number=1, 'false_positive', 'true_positive') AS label FROM numbers(2)""")
            rows = [json.loads(line) for line in str(db.query(NOISE_QUERY, "JSONEachRow")).splitlines()]
            item, = noise_report(rows)
            self.assertEqual((item["alerts_24h"], item["baseline_per_day"]), (5, 1))
            self.assertEqual((item["reviewed"], item["incident_fp_fraction"]), (1, 1))
            self.assertTrue(item["suggestion"])
            rows[0].update(previous_week=0, reviewed=0, false_positives=0)
            item, = noise_report(rows)
            self.assertIsNone(item["suggestion"])
            self.assertIsNone(item["incident_fp_fraction"])

    def test_cost_attribution(self):
        from scripts.ops.cost_report import estimate, PARTS, SOURCES, SCANS
        inputs = {
            PARTS: [dict(compressed=100, uncompressed=400, disk=150)],
            SOURCES: [dict(source="audit", logical_bytes_24h=2000000000,
                           events=100, investigated_traces=4, empty_messages=0)],
            SCANS: [dict(rule_id="example", attributed_bytes=500000000,
                         attributed_ms=3, batches=2)],
        }
        cost = estimate(inputs.get, 0.2, 0.04, [dict(rule_id="example", alerts_24h=1)])
        self.assertEqual(cost["compression_ratio"], 4)
        self.assertEqual(cost["sources"][0]["estimated_30_day_storage_usd"], 3)
        self.assertEqual(cost["aggregate_rules"][0]["estimated_scan_usd"], 0.02)
        self.assertEqual(cost["aggregate_rules"][0]["alerts_per_scan_gb"], 2)
        inputs[PARTS][0]["compressed"] = 0
        self.assertIsNone(estimate(inputs.get, 1, 1, [])["sources"][0]["estimated_30_day_storage_usd"])
        with self.assertRaises(ValueError):
            estimate(inputs.get, float("nan"), 1, [])


class AuditCollectors(unittest.TestCase):
    def test_http_envelopes(self):
        from scripts.ops.collect_audit import api_page, validate_link
        base = "https://provider.test/audit"
        link = base + "?page=2"
        with patch.dict("os.environ", CUTOS_AUDIT_TOKEN="fixture"), patch("urllib.request.build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            for source, body, nxt in [
                ("github", [{"action": "repo.create"}], link),
                ("okta", [{"eventType": "user.login"}], link),
                ("workspace", {"items": [{"events": [{"name": "login"}]}], "nextPageToken": "a&b"}, "a&b"),
                ("entra", {"value": [{"activityDisplayName": "Sign in"}], "@odata.nextLink": link}, link),
            ]:
                response.headers = {"Link": f'<{link}>; rel="next"'}
                response.read.return_value = json.dumps(body).encode()
                rows, token = api_page(source, base, None)
                self.assertEqual(token, nxt)
                self.assertTrue(normalize(source, rows[0], "id")["message"])
                api_page(source, base, token)
                req = opener.return_value.open.call_args.args[0]
                self.assertEqual(req.full_url, base + "?pageToken=a%26b" if source == "workspace" else link)
                self.assertEqual(req.get_header("Authorization"), ("SSWS" if source == "okta" else "Bearer") + " fixture")
        for url in ["https://other.test/audit", "http://provider.test/audit", base + "/other"]:
            with self.assertRaises(ValueError):
                validate_link(base, url)

    def test_aws_pages(self):
        from scripts.ops.collect_audit import aws_page
        client = Mock()
        config = dict(start="2026-01-01T00:00:00Z", end="2026-01-02T00:00:00Z", group="logs")
        client.lookup_events.return_value = {"Events": [{"EventName": "Example"}], "NextToken": "next"}
        self.assertEqual(aws_page("cloudtrail", config, "prior", client), ([{"eventName": "Example"}], "next"))
        self.assertEqual(client.lookup_events.call_args.kwargs["NextToken"], "prior")
        client.filter_log_events.return_value = {"events": [{"message": "2 " + "- " * 11 + "ACCEPT OK"}]}
        self.assertEqual(aws_page("vpc", config, None, client), ([{"action": "ACCEPT"}], None))

    def test_resume_only_acknowledged_pages(self):
        from scripts.ops.collect_audit import collect_pages
        producer = Mock()
        fetch = Mock(side_effect=lambda token: ([dict(action="repo.create", private="hidden")],
                                                 None if token else "page2"))
        with TemporaryDirectory() as tmp:
            args = ("github", {"account": "demo"}, Path(tmp)/"db", producer, fetch, 1)
            producer.flush.return_value = 1
            with self.assertRaises(RuntimeError):
                collect_pages(*args)
            producer.flush.return_value = 0
            producer.produce.side_effect = lambda *a, **kw: kw["on_delivery"](None, None)
            self.assertEqual(collect_pages(*args), (1, False))
            self.assertEqual(collect_pages(*args), (1, True))
            self.assertEqual(collect_pages(*args), (0, True))
            self.assertEqual([c.args[0] for c in fetch.call_args_list], [None, None, "page2"])
            self.assertNotIn(b"hidden", producer.produce.call_args.kwargs["value"])


class DriftDelivery(unittest.TestCase):
    def test_retry_change_and_recovery(self):
        from scripts.ops.control_drift import notify
        alerts = [{"control": "auth", "reason": "silent_source", "secret": "omit"}]
        with TemporaryDirectory() as tmp, patch.dict("os.environ", CUTOS_DRIFT_URL="https://example.org/alerts"), \
                patch("urllib.request.build_opener") as build:
            state = Path(tmp)/"drift.sqlite"
            send = build.return_value.open
            response = send.return_value.__enter__.return_value
            self.assertFalse(notify([], state))
            response.status = 503
            with self.assertRaises(RuntimeError):
                notify(alerts, state)
            response.status = 204
            self.assertTrue(notify(alerts, state))
            self.assertNotIn(b"omit", send.call_args.args[0].data)
            self.assertFalse(notify(alerts, state))
            self.assertTrue(notify([], state))
            self.assertEqual(json.loads(send.call_args.args[0].data)["status"], "resolved")
            self.assertEqual(send.call_count, 3)


class QueueCapture(unittest.TestCase):
    def test_private_capture_and_review_gate(self):
        from scripts.ops.select_dlq import capture
        broker = Mock()
        broker.get_watermark_offsets.return_value = (2, 6)
        position = Mock(topic="raw-logs-dlq", partition=1, offset=3)
        msg = broker.poll.return_value
        msg.error.return_value = None
        msg.topic.return_value = position.topic
        msg.partition.return_value = 1
        msg.offset.side_effect = [3, 5, 3]
        msg.value.return_value = b"unparsed record"
        with TemporaryDirectory() as tmp:
            target = Path(tmp)/"review"
            with self.assertRaises(RuntimeError):
                capture(broker, position, 2, target)
            self.assertFalse(target.exists())
            self.assertEqual(capture(broker, position, 1, target), 1)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(target.read_text())["offset"], 3)
            with target.open("rb") as stream, self.assertRaises(ValueError):
                collect(stream, position.topic, None)
            broker.commit.assert_not_called()


class FeedbackShadow(unittest.TestCase):
    def test_temporal_holdout(self):
        from scripts.ops.shadow_feedback import evaluate
        rows = [dict(reviewed_ms=i, outcome="true_positive" if i%2 else "false_positive",
                     score=0.9 if i%2 else 0.7) for i in range(200)]
        self.assertEqual(evaluate(rows[:-1])["status"], "insufficient_labels")
        result = evaluate(rows)
        self.assertEqual(result["holdout"], 50)
        self.assertEqual(result["candidate_brier"], 0)
        for row in rows[150:]:
            row["score"] = 0.7 if row["score"] == 0.9 else 0.9
        self.assertGreater(evaluate(rows)["candidate_brier"], 0.9)

    def test_feedback_insert_and_latest_label(self):
        from chdb.session import Session
        from demo.playground.schema import local_schema
        from scripts.ops.shadow_feedback import QUERY
        import re
        import uuid
        route = Path("dashboard/src/app/api/investigations/[id]/route.ts").read_text()
        sql = re.search(r"`(INSERT INTO feedback_labels [^`]+)`", route).group(1)
        with Session() as db:
            for ddl in local_schema():
                if ddl.startswith(("CREATE DATABASE", "CREATE TABLE IF NOT EXISTS clif_logs.feedback_labels\n")):
                    db.query(ddl)
            db.query("USE clif_logs")
            event = str(uuid.uuid4())
            for label in ("true_positive", "unknown"):
                db.query(sql, params=dict(feedback=str(uuid.uuid4()), event=event, label=label,
                                          actor="analyst", score=0.75))
                output = str(db.query(QUERY, "JSONEachRow")).strip()
                if label == "unknown":
                    self.assertFalse(output)
                else:
                    self.assertEqual(json.loads(output)["outcome"], label)


class ContainmentLeases(unittest.TestCase):
    def test_worker_restart_renewal_and_expiry(self):
        from demo.securebank.leases import Leases
        with TemporaryDirectory() as tmp, patch("demo.securebank.leases.time.time") as clock:
            path = Path(tmp) / "leases"
            first = Leases(path, 60)
            clock.return_value = 100
            first.change("ip", "192.0.2.12", {"reason": "test"})
            second = Leases(path, 60)
            clock.return_value = 150
            self.assertEqual(second.active("ip", "192.0.2.12")["expires_at"], 160)
            second.change("ip", "192.0.2.12", {"reason": "renewed"})
            clock.return_value = 160
            self.assertEqual(first.active("ip", "192.0.2.12")["expires_at"], 210)
            clock.return_value = 210
            self.assertFalse(second.active("ip"))
            self.assertFalse(first.active("ip", "192.0.2.12"))
            with first.connection() as db:
                self.assertEqual(db.execute("SELECT action FROM history ORDER BY id").fetchall(),
                                 [("blocked",), ("renewed",), ("expired",)])

    def test_adapter_auth_and_rollback(self):
        import secrets
        token = secrets.token_hex(32)
        with TemporaryDirectory() as tmp, patch.dict("os.environ", CUTOS_RESPONSE_TOKEN=token,
                                                    CUTOS_LEASE_DB=str(Path(tmp)/"leases")):
            from demo.securebank import app as bank
            client = bank.app.test_client()
            headers = {"Authorization": "Bearer " + token}
            with patch.object(bank, "log_security"), patch.object(bank, "send_log"):
                for suffix, body in [("-ip", {"ip": "192.0.2.12"}), ("", {"username": "fixture"})]:
                    endpoint = "/api/block" + suffix
                    self.assertEqual(client.post(endpoint, json=body).status_code, 403)
                    res = client.post(endpoint, headers=headers, json=body)
                    self.assertEqual(res.status_code, 200)
                    self.assertIn("expires_at", res.json)
                    res = client.post("/api/unblock" + suffix, headers=headers, json=body)
                    self.assertEqual(res.json["status"], "unblocked")
                with bank._leases.connection() as db:
                    self.assertEqual(db.execute("SELECT count() FROM history WHERE action='released'").fetchone()[0], 2)
