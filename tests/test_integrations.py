import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.endpoint_ingest import (
    build_active_response_command,
    diff_command_output,
    issue_enrollment_token,
    match_vulnerabilities,
    normalize_agentless_poll,
    normalize_fim_event,
    normalize_inventory_snapshot,
    normalize_rootcheck_event,
    normalize_sca_results,
    normalize_yara_hit,
    parse_clamav_line,
    plan_agent_upgrade,
    validate_remote_group_config,
)
from scripts.ops.nsm_ingest import (
    build_live_host_query,
    normalize_suricata_eve,
    normalize_zeek_event,
)


class IntegrationLayerTests(unittest.TestCase):
    def test_enrollment_config_and_upgrade(self):
        tok = issue_enrollment_token("web-01", ["linux", "prod"], "signing-secret-123456")
        self.assertTrue(tok["mtls_required"])
        cfg = validate_remote_group_config({"group": "prod", "os": "linux", "fim_paths": ["/etc"]})
        self.assertTrue(cfg["valid"])
        plan = plan_agent_upgrade(
            [{"id": "1", "hostname": "old", "version": "1.2.0"}, {"id": "2", "hostname": "new", "version": "2.0.0"}],
            "2.0.0",
        )
        self.assertEqual([p["agent_id"] for p in plan], ["1"])

    def test_agentless_and_fim_with_diff_and_whodata(self):
        poll = normalize_agentless_poll({"protocol": "ssh", "host": "fw-01", "command": "show ver", "output": "v1"})
        self.assertEqual(poll["protocol"], "ssh")
        fim = normalize_fim_event({
            "target_kind": "file",
            "hostname": "srv-01",
            "path": "/etc/sudoers",
            "content_before": "root ALL=(ALL) ALL\n",
            "content_after": "root ALL=(ALL) ALL\nbob ALL=(ALL) NOPASSWD: ALL\n",
            "audit": {"user": "bob", "uid": 1001, "process": "/usr/bin/vim"},
        })
        self.assertIn("NOPASSWD", fim["diff"])
        self.assertEqual(fim["who_user"], "bob")

    def test_inventory_cve_sca_rootcheck_yara_clamav_cmd_diff(self):
        inv = normalize_inventory_snapshot({
            "hostname": "app-01",
            "os_name": "ubuntu",
            "packages": [{"name": "openssl", "version": "3.0.2"}],
        })
        vulns = match_vulnerabilities(inv, [{"package": "openssl", "fixed_version": "3.0.14", "cve_id": "CVE-2024-5535", "severity": "high", "cvss": 7.5}])
        self.assertEqual(vulns[0]["cve_id"], "CVE-2024-5535")
        sca = normalize_sca_results("app-01", "cis-ubuntu", [{"id": "1.1", "result": "pass"}, {"id": "1.2", "result": "fail"}])
        self.assertEqual(sca["score_percent"], 50.0)
        rc = normalize_rootcheck_event({"hostname": "app-01", "finding_kind": "hidden_process", "target": "pid:444"})
        self.assertEqual(rc["severity"], "critical")
        yh = normalize_yara_hit({"hostname": "app-01", "rule": "webshell_php", "file_path": "/var/www/x.php"})
        self.assertEqual(yh["event_type"], "malware_yara")
        cv = parse_clamav_line("/tmp/eicar.com: Eicar-Signature FOUND", hostname="app-01")
        self.assertIsNotNone(cv)
        assert cv is not None
        self.assertEqual(cv["signature"], "Eicar-Signature")
        cd = diff_command_output("open-ports", "app-01", "22\n", "22\n4444\n")
        self.assertTrue(cd["changed"])

    def test_active_response_guards(self):
        cmd = build_active_response_command(action="block_ip", hostname="fw-01", target="198.51.100.7", actor="alice", approval_id="apr-1")
        self.assertTrue(cmd["dry_run"])
        with self.assertRaises(ValueError):
            build_active_response_command(action="disable_user", hostname="srv-01", target="root", actor="alice", approval_id="apr-1")
        with self.assertRaises(ValueError):
            build_active_response_command(action="kill_process", hostname="srv-01", target="1", actor="alice", approval_id="apr-1")

    def test_suricata_zeek_ja4_and_live_osquery(self):
        ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        s = normalize_suricata_eve({
            "event_type": "tls",
            "src_ip": "10.0.0.5",
            "dest_ip": "198.51.100.9",
            "tls": {"sni": "evil.example", "ja4": ja4},
        })
        self.assertEqual(s["ja4"], ja4)
        z = normalize_zeek_event("files", {"id.orig_h": "10.0.0.5", "sha256": "abc123", "ja4": ja4})
        self.assertEqual(z["file_sha256"], "abc123")
        q = build_live_host_query("web-01", "SELECT pid, name FROM processes LIMIT 20")
        self.assertTrue(q["read_only"])
        with self.assertRaises(ValueError):
            build_live_host_query("web-01", "DELETE FROM processes")
        with self.assertRaises(ValueError):
            build_live_host_query("web-01", "SELECT * FROM shadow_table")


if __name__ == "__main__":
    unittest.main()
