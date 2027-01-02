import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from connectors.collect import CATALOG, collect, normalize, publish


SAMPLES = {
    "aws-cloudtrail": {"eventName": "ListBuckets", "requestParameters": {"password":"private"}},
    "aws-vpc-flow": {"srcaddr":"192.0.2.33","dstaddr":"192.0.2.44","dstport":443,"protocol":6},
    "github-audit": {"action":"repo.create"},
    "kubernetes-audit": {"verb":"get","objectRef":{"resource":"configmaps"}},
    "google-workspace": {"id":{"applicationName":"admin"},"events":[{"name":"login"}]},
    "entra-id": {"activityDisplayName":"Add group"},
    "okta-system-log": {"eventType":"user.authentication.sso"},
    "zeek": {"id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2","ja4":"fixture"},
    "suricata": {"src_ip":"192.0.2.22","dest_ip":"192.0.2.23","tls":{"ja4s":"fixture"}},
    "sysmon": {"EventData":{"Image":r"C:\private\fixture.exe","ProcessId":123}},
    "tetragon": {"process_exec":{"process":{"binary":"/private/fixture","pid":321}}},
}


class CollectorTests(unittest.TestCase):
    def test_catalog_exports_strip_unselected_data(self):
        self.assertEqual({k for k,v in CATALOG.items() if v.get("jsonl")},set(SAMPLES))
        for source,fields in SAMPLES.items():
            with self.subTest(source=source):
                event = normalize(source,dict(fields,timestamp="2027-01-02T00:00:00Z",token="private"),"demo")
                self.assertNotIn("private",json.dumps(event))
                if source in ("zeek","suricata"):
                    self.assertIn("fixture",event["metadata"].values())
        with self.assertRaises(ValueError):
            normalize("zeek",dict(SAMPLES["zeek"],ts=123,**{"id.orig_p":65536}),"demo")

    def test_checkpoint_only_after_ack(self):
        with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(":memory:") as db:
            path=Path(tmp)/"audit"
            line=json.dumps({"Records":[dict(SAMPLES["aws-cloudtrail"],eventTime="2027-01-02T00:00:00Z")]})
            path.write_text(line+"\n"+line)
            def run(send):
                return collect(path,db,"aws-cloudtrail","fixture",send)
            class Failed:
                def produce(self,*args,**kwargs):
                    kwargs["on_delivery"]("rejected",None)
                def flush(self,timeout):
                    return 0
            with self.assertRaises(RuntimeError):
                run(lambda topic,rows:publish(Failed(),topic,rows))
            sent=[]
            self.assertEqual(run(lambda topic,rows:sent.extend(rows)),1)
            self.assertEqual(run(lambda *_:self.fail()),0)
            with path.open("a") as stream:
                stream.write("\n")
            self.assertEqual(run(lambda topic,rows:sent.extend(rows)),1)
            self.assertEqual(len(sent),2)
            path.write_text("{}\n")
            with self.assertRaises(ValueError):
                run(lambda *_:self.fail())
