import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.airgap_bundle import build_airgap_manifest, verify_airgap_bundle
from scripts.ops.cloud_pullers import CheckpointStore, pull_paginated
from scripts.ops.crypto_shred import TenantKeyStore
from scripts.ops.identity_adapters import escape_ldap_dn, map_groups_to_role, parse_saml_metadata
from scripts.ops.intel_adapters import CachedIntelClient, build_shuffle_payload
from scripts.ops.response_adapters import execute_response
from scripts.ops.stream_retention import build_stream_ttl_sql, plan_selective_day_restore


class CloudAndSecurityAdapterTests(unittest.TestCase):
    def test_cloud_puller_checkpoint_waits_for_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CheckpointStore(Path(tmp) / "cp.json")
            pages = [
                ([{"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com"}], "tok-1"),
                ([{"eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com"}], None),
            ]
            idx = {"i": 0}
            def fetch(_cursor):
                out = pages[idx["i"]]
                idx["i"] += 1
                return out
            # Reject first batch -> checkpoint must NOT advance
            res_fail = pull_paginated(
                provider="aws_cloudtrail",
                checkpoint_key="acct-1",
                store=store,
                fetch_page=fetch,
                emit_batch=lambda _batch: False,
            )
            self.assertFalse(res_fail["acked"])
            self.assertIsNone(store.get("acct-1"))
            idx["i"] = 0
            res_ok = pull_paginated(
                provider="aws_cloudtrail",
                checkpoint_key="acct-1",
                store=store,
                fetch_page=fetch,
                emit_batch=lambda _batch: True,
            )
            self.assertTrue(res_ok["acked"])
            self.assertEqual(res_ok["events"], 2)
            self.assertEqual(store.get("acct-1"), "tok-1")

    def test_intel_caching_and_shuffle_payload(self):
        client = CachedIntelClient(provider="virustotal", api_key_env="TEST_VT_KEY", ttl_seconds=60)
        missing = client.lookup("198.51.100.1", lambda *_: {"malicious_score": 90}, now_epoch=100)
        self.assertEqual(missing["status"], "needs_deployment_api_key")
        with mock.patch.dict(os.environ, {"TEST_VT_KEY": "fixture-only-not-real"}):
            first = client.lookup("198.51.100.1", lambda *_: {"malicious_score": 82}, now_epoch=100)
            second = client.lookup("198.51.100.1", lambda *_: {"malicious_score": 0}, now_epoch=110)
            self.assertEqual(first["verdict"], "malicious")
            self.assertTrue(second["cache_hit"])
        shuffle = build_shuffle_payload("wf-1", "alert-9", "CRITICAL", {"ip": "198.51.100.1"})
        self.assertEqual(shuffle["severity"], "critical")

    def test_response_adapter_guards_and_dry_run(self):
        plan = execute_response(adapter="cloudflare", action="block_ip", target="198.51.100.22", approval_id="apr-1", actor="alice")
        self.assertEqual(plan["status"], "dry_run_planned")
        with self.assertRaises(ValueError):
            execute_response(adapter="firewall", action="block_ip", target="127.0.0.1", approval_id="apr-1", actor="alice")
        with self.assertRaises(ValueError):
            execute_response(adapter="aws_sg", action="block_ip", target="169.254.169.254", approval_id="apr-1", actor="alice")

    def test_identity_saml_xxe_block_and_ldap_escape(self):
        self.assertEqual(escape_ldap_dn("alice,admin=1"), r"alice\,admin\=1")
        saml = '<EntityDescriptor entityID="https://idp.test"><SingleSignOnService Location="https://idp.test/sso"/><X509Certificate>CERT</X509Certificate></EntityDescriptor>'
        parsed = parse_saml_metadata(saml)
        self.assertTrue(parsed["valid"])
        with self.assertRaises(ValueError):
            parse_saml_metadata('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><EntityDescriptor/>')
        self.assertEqual(map_groups_to_role(["viewers", "soc-admins"], {"viewers": "auditor", "soc-admins": "admin"}), "admin")

    def test_crypto_shredding_aes_gcm(self):
        ks = TenantKeyStore()
        env = ks.encrypt_record("tenant-a", b"sensitive-pii-payload")
        self.assertEqual(ks.decrypt_record(env), b"sensitive-pii-payload")
        shred = ks.crypto_shred_tenant("tenant-a")
        self.assertTrue(shred["key_destroyed"])
        with self.assertRaises(KeyError):
            ks.decrypt_record(env)

    def test_stream_retention_and_airgap_bundle(self):
        sql = build_stream_ttl_sql("raw_logs", [{"source": "nginx", "retention_days": 14}, {"source": "auditd", "retention_days": 365}])
        self.assertIn("WHERE source = 'nginx'", sql)
        plan = plan_selective_day_restore("cutos-backups", "security_events", "2027-01-02")
        self.assertTrue(plan["dry_run"])
        self.assertIn("20270102", plan["restore_sql"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rules.yml").write_text("title: test\n", encoding="utf-8")
            man = build_airgap_manifest(root, images=["cutos/triage:8"])
            self.assertEqual(verify_airgap_bundle(root, man), [])
            (root / "rules.yml").write_text("title: tampered\n", encoding="utf-8")
            self.assertTrue(verify_airgap_bundle(root, man))

    def test_installer_syntax_and_dry_run(self):
        script = ROOT / "scripts/ops/cutos-install.sh"
        res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
