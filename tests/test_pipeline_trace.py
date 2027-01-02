"""Run the actual v8 model and Kafka serializers. Only the broker is mocked."""
import asyncio
import importlib
import json
import os
from pathlib import Path
import sys
import unittest
import uuid
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
AGENTS = ROOT / "agents"
MODELS = AGENTS / "triage" / "models"


class PipelineTraceTests(unittest.TestCase):
    def test_no_implicit_signing_key(self):
        with patch.dict(os.environ, CLIF_HMAC_KEY=""), patch.dict(sys.modules), \
                patch.object(sys, "path", [str(AGENTS / "verifier"), *sys.path]):
            import message_signer
            self.assertEqual(message_signer.make_headers(b"payload"), [])
            self.assertFalse(message_signer.extract_and_verify(b"payload", [("x-clif-hmac", None)]))

    def test_pipeline(self):
        parent = "00-abcdabcdabcdabcdabcdabcdabcdabcd-0123456789abcdef-01"
        start = 1741513180440
        event = dict(traceparent=parent, ingest_ms=start, hostname="fixture",
                     message_body="Failed password for root from 10.0.0.1 port 22 ssh2",
                     timestamp="2024-01-15T10:30:00Z", source_type="syslog", event_id="77c01862-10b6-4bc1-b70c-6c5294624757")
        with patch.dict(os.environ, MODEL_LGBM_PATH=str(MODELS / "lgbm_v8.onnx"),
                        FEATURE_SCALER_PATH=str(MODELS / "feature_scaler_v8.json"),
                        MANIFEST_PATH=str(MODELS / "manifest_v8.json"),
                        CLIF_HMAC_KEY="ephemeral-test-only"), patch.dict(sys.modules), \
                patch.object(sys, "path", [str(AGENTS / "triage"), str(AGENTS / "verifier"), *sys.path]):
            import app
            from model_ensemble import LightGBMONNX
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                LightGBMONNX(str(MODELS / "manifest_v8.json"))
            agent = app.TriageAgent()
            agent._processor = app.TriageProcessor()
            try:
                agent._producer = Mock()
                agent._producer.flush.return_value = 0
                agent._consumer = Mock()
                agent._flush_batch([event], ["raw-logs"])
                records = {call.kwargs["topic"]: call.kwargs
                           for call in agent._producer.produce.call_args_list}
                self.assertEqual(set(records), {"triage-scores", "anomaly-alerts", "hunter-tasks"})
                scored = json.loads(records["triage-scores"]["value"])
                drivers = json.loads(scored["shap_top_features"])
                self.assertEqual(len(drivers), 5)
                for driver in drivers.values():
                    self.assertAlmostEqual(driver["original_score"] - driver["zero_score"],
                                           driver["contribution"], places=5)
                payload = json.loads(records["hunter-tasks"]["value"])
                for record in records.values():
                    self.assertEqual(dict(record["headers"])["traceparent"].decode(), payload["traceparent"])
                    self.assertEqual(json.loads(record["value"])["traceparent"], payload["traceparent"])
            finally:
                agent._processor.shutdown()

            spans = {parent, payload["traceparent"]}
            for stage in ("hunter", "verifier"):
                with patch.dict(sys.modules), patch.object(sys, "path", [str(AGENTS / stage), *sys.path]):
                    for module in ("models", "config", "output_writer"):
                        sys.modules.pop(module, None)
                    writer = importlib.import_module("output_writer")
                    producer = AsyncMock()
                    if stage == "hunter":
                        verdict = writer.HunterVerdict(event["event_id"], "", "", "completed",
                            "fixture", "", "", 0.9, "high", "SIGMA_MATCH", "", "{}", [], [], [], "", 0.9)
                        publisher = writer.OutputWriter(producer, None)
                    else:
                        verdict = writer.VerifierVerdict(alert_id=payload["alert_id"], investigation_id=investigation)
                        publisher = writer.OutputWriter(producer)
                    asyncio.run(publisher.publish_verdict(stage + "-results", verdict, payload))
                    record = producer.send_and_wait.await_args.kwargs
                    payload = json.loads(record["value"])
                    if stage == "hunter":
                        investigation = payload["investigation_id"]
                        self.assertEqual(uuid.UUID(investigation).version, 4)
                    self.assertEqual(payload["investigation_id"], investigation)
                    self.assertTrue(writer.message_signer.extract_and_verify(record["value"], record["headers"]))
                    self.assertEqual(dict(record["headers"])["traceparent"].decode(), payload["traceparent"])
                    self.assertEqual(payload["traceparent"][3:35], parent[3:35])
                    self.assertEqual(payload["ingest_ms"], start)
                    spans.add(payload["traceparent"])
            self.assertEqual(len(spans), 4)
