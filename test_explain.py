#!/usr/bin/env python3
import urllib.request
import json

data = json.dumps({"message_entropy": 4.5, "message_length_log": 3.2}).encode()
req = urllib.request.Request(
    "http://localhost:8200/explain",
    data=data,
    headers={"Content-Type": "application/json"},
    method="POST",
)
resp = urllib.request.urlopen(req, timeout=15)
result = json.loads(resp.read().decode())
print(json.dumps(result, indent=2)[:1000])
