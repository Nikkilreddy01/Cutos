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

    def test_versioned_snapshot_and_retention(self):
        from unittest.mock import Mock
        import pyarrow as pa
        import pyarrow.parquet as pq
        from scripts.security.verify_chain_of_custody import snapshot, archive

        rows = [{"event_id": "a", "trace": "b", "time": "2027-01-01", "model": "8.0",
                 "rules_digest": "f" * 64, "nested": {"tags": ["example"]}}]
        root = bundle_root(rows)
        data = snapshot(rows, root)
        restored = pq.read_table(pa.BufferReader(data)).to_pylist()
        self.assertEqual(bundle_root([json.loads(r["record"]) for r in restored]), root)
        with self.assertRaises(ValueError):
            snapshot(rows, "0" * 64)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.parquet"
            path.write_bytes(data)
            self.assertTrue(verify_export(path, root))
            self.assertFalse(verify_export(path, "0" * 64))
        client = Mock()
        client.put_object.return_value = {"VersionId": "v1"}
        client.head_object.side_effect = lambda **kw: client.put_object.call_args.kwargs
        self.assertEqual(archive(client, "bucket", data, root, 1), "v1")
        self.assertEqual(client.put_object.call_args.kwargs["IfNoneMatch"], "*")
        client.head_object.side_effect = None
        client.head_object.return_value = {}
        with self.assertRaises(ValueError):
            archive(client, "bucket", data, root, 1)
        del rows[0]["rules_digest"]
        with self.assertRaises(ValueError):
            snapshot(rows, bundle_root(rows))
