import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.agent_health import evaluate_heartbeats, filter_hosts_by_label, set_host_labels
from scripts.ops.feed_scoring import score_feeds
from scripts.ops.noise_tuner import compute_noise_scores, render_override_suggestion_yaml
from scripts.ops.rule_pack import sign_manifest, verify_manifest_signature
from scripts.ops.scheduled_report import build_report


class BatchHTests(unittest.TestCase):
    def test_agent_labels_and_heartbeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "labels.json"
            reg = set_host_labels(reg_path, "web-01", {"env": "prod", "tier": "edge"})
            set_host_labels(reg_path, "db-01", {"env": "prod", "tier": "core"})
            self.assertEqual(filter_hosts_by_label(reg, "tier", "edge"), ["web-01"])
            alerts = evaluate_heartbeats(
                [
                    {"hostname": "web-01", "last_seen_epoch": 1000, "labels": reg["web-01"]},
                    {"hostname": "db-01", "last_seen_epoch": 650},
                    {"hostname": "app-01", "last_seen_epoch": 10},
                ],
                now_epoch=1050,
            )
            self.assertEqual([(a["hostname"], a["state"]) for a in alerts], [("app-01", "disconnected"), ("db-01", "stale")])

    def test_feed_scoring_recommendations(self):
        scored = score_feeds(
            [
                {"feed_id": "good-feed", "true_positives": 18, "false_positives": 2, "hours_since_update": 1},
                {"feed_id": "noisy-feed", "true_positives": 1, "false_positives": 19, "hours_since_update": 1},
                {"feed_id": "stale-feed", "true_positives": 10, "false_positives": 0, "hours_since_update": 72},
            ]
        )
        by_id = {row["feed_id"]: row for row in scored}
        self.assertEqual(by_id["good-feed"]["recommendation"], "keep")
        self.assertEqual(by_id["noisy-feed"]["recommendation"], "disable_or_raise_confidence")
        self.assertEqual(by_id["stale-feed"]["recommendation"], "check_feed_poller")

    def test_noise_tuner_and_override_diff(self):
        scored = compute_noise_scores(
            [
                {"rule_id": "sigma-noisy", "alerts_per_day": 40, "reviewed": 10, "false_positives": 9},
                {"rule_id": "sigma-clean", "alerts_per_day": 2, "reviewed": 10, "false_positives": 0},
            ]
        )
        self.assertTrue(scored[0]["suggest_override"])
        self.assertFalse(scored[1]["suggest_override"])
        yaml_diff = render_override_suggestion_yaml(scored)
        self.assertIn("sigma-noisy", yaml_diff)
        self.assertNotIn("sigma-clean", yaml_diff)

    def test_manifest_hmac_signature(self):
        secret = "unit-test-signing-key-123456"
        manifest = {"version": "1.2.3", "ruleset_digest": "abc123", "files": {"a.yml": "deadbeef"}}
        signed = sign_manifest(manifest, secret)
        self.assertTrue(verify_manifest_signature(signed, secret))
        self.assertFalse(verify_manifest_signature(signed, "wrong-test-signing-key-99999"))
        tampered = dict(signed, version="9.9.9")
        self.assertFalse(verify_manifest_signature(tampered, secret))
        with self.assertRaises(ValueError):
            sign_manifest(manifest, "short")

    def test_scheduled_report_formats_and_csv_guard(self):
        metrics = {"events_ingested": 1000, "security_alerts": 12, "true_positives": 3, "open_cases": 2}
        rules = [{"rule_id": "=cmd|'/C calc'!A0", "alerts": 5, "false_positives": 1, "severity": "high"}]
        md = build_report(metrics, rules, fmt="markdown")
        self.assertIn("Cutos Security Operations Report", md)
        csv_out = build_report(metrics, rules, fmt="csv")
        self.assertIn("'=cmd|", csv_out)
        data = json.loads(build_report(metrics, rules, fmt="json"))
        self.assertEqual(data["metrics"]["security_alerts"], 12)


if __name__ == "__main__":
    unittest.main()
