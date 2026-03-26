#!/usr/bin/env python3
"""Quick test for LanceDB search performance."""
import time
import urllib.request
import json
import sys

BASE = "http://127.0.0.1:8100"

queries = [
    ("search", "/search?q=suspicious+login+attempt&limit=5"),
    ("search", "/search?q=malware+detection&limit=5"),
    ("search", "/search?q=brute+force+attack&limit=5"),
    ("similar", "/similar"),
    ("health", "/health"),
    ("tables", "/tables"),
]

for label, path in queries:
    url = BASE + path
    try:
        t0 = time.time()
        if label == "similar":
            # POST with JSON body
            data = json.dumps({"event_id": "test-event", "text": "failed SSH login from unknown IP", "limit": 3}).encode()
            req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
            r = urllib.request.urlopen(req, timeout=30)
        else:
            r = urllib.request.urlopen(url, timeout=30)
        body = r.read()
        elapsed = time.time() - t0
        resp = json.loads(body)
        
        if label == "search":
            results = resp.get("results", [])
            print(f"[{label:8s}] {elapsed:.3f}s  status={r.status}  results={len(results)}")
            for i, hit in enumerate(results[:2]):
                dist = hit.get("_distance", "?")
                eid = str(hit.get("event_id", ""))[:40]
                print(f"           hit[{i}] dist={dist:.4f}  event_id={eid}")
        elif label == "similar":
            results = resp.get("results", [])
            print(f"[{label:8s}] {elapsed:.3f}s  status={r.status}  results={len(results)}")
        elif label == "tables":
            print(f"[{label:8s}] {elapsed:.3f}s  status={r.status}")
            for t in resp.get("tables", []):
                print(f"           {t['name']}: {t['rows']} rows, {t.get('indexes', '?')} indexes")
        else:
            print(f"[{label:8s}] {elapsed:.3f}s  status={r.status}  body={body.decode()[:120]}")
    except Exception as e:
        elapsed = time.time() - t0
        print(f"[{label:8s}] {elapsed:.3f}s  ERROR: {e}")

print("\nDone.")
