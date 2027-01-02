import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from demo.securebank.leases import LeaseStore


class LeaseTests(unittest.TestCase):
    def test_workers_share_renewals_and_expiry(self):
        with TemporaryDirectory() as tmp:
            db = Path(tmp) / "leases"
            now = 1000
            a = LeaseStore(db, lambda: now)
            b = LeaseStore(db, lambda: now)
            a.block("user", "tester", {}, 60)
            now += 45
            b.block("user", "tester", {}, 60)
            now += 20
            self.assertEqual(a.expire(), [])
            self.assertIn("tester", a.active("user"))
            now += 40
            self.assertEqual(b.active("user"), {})
            self.assertEqual(len(b.expire()), 1)
            self.assertEqual(a.expire(), [])
            for invalid in [True, 0, -1, 7201, "60"]:
                with self.assertRaises(ValueError):
                    a.block("user", "tester", {}, invalid)

    def test_adapter_requires_token_and_rolls_back(self):
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "CUTOS_LEASE_DB": str(Path(tmp) / "leases"),
            "CUTOS_SOAR_TOKEN": secrets.token_hex(32),
        }):
            from demo.securebank import app as bank
            headers = {"Authorization": "Bearer " + os.environ["CUTOS_SOAR_TOKEN"]}
            client = bank.app.test_client()
            now = 1000
            with patch.object(bank, "_leases", LeaseStore(os.environ["CUTOS_LEASE_DB"], lambda: now)), \
                    patch.object(bank, "log_security"), patch.object(bank, "send_log"):
                for path, key, target, listing in [("/api/block-ip", "ip", "192.0.2.1", "/api/blocked-ips"),
                                                    ("/api/block", "username", "tester", "/api/blocked-users")]:
                    body = {key: target, "lease_seconds": 120}
                    self.assertEqual(client.post(path, json=body).status_code, 403)
                    self.assertEqual(client.post(path, json=body, headers=headers).json["status"], "blocked")
                    self.assertIn(target, client.get(listing, headers=headers).json["blocked"])
                    now += 120
                    self.assertEqual(client.get(listing, headers=headers).json["blocked"], {})
                    with patch("builtins.print") as audit:
                        client.get("/health")
                        self.assertIn("soar.lease.expired", str(audit.call_args_list))
