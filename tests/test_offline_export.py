import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.security.verify_chain_of_custody import bundle_root, verify_export


class ExportTests(unittest.TestCase):
    def test_tamper(self):
        rows = [{"event": i} for i in range(3)]
        digest = bundle_root(rows)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "incident.json"
            path.write_text(json.dumps(rows))
            self.assertTrue(verify_export(path, digest))
            for altered in (rows[::-1], rows[:-1], rows + [rows[-1]], [{"event": 8}] + rows[1:]):
                path.write_text(json.dumps(altered))
                self.assertFalse(verify_export(path, digest))
            with self.assertRaises(ValueError):
                bundle_root([])
