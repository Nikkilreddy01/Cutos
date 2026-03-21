"""Parse EVTX baseline files into a structured benign-labeled CSV.
Uses the Rust-based 'evtx' library for reliable parsing."""
from Evtx import PyEvtxParser
import json
import csv
import os

BASE = r"C:\CLIF\agents\Data\Latest_Dataset\02_Windows_Event"
OUT = os.path.join(BASE, "baseline_benign.csv")

FIELDS = ["timestamp", "event_id", "channel", "computer", "provider",
          "level", "task", "opcode", "process_id", "thread_id", "label"]

def parse_evtx_file(filepath, channel_hint):
    rows = []
    errors = 0
    parser = PyEvtxParser(filepath)
    for record in parser.records_json():
        try:
            data = json.loads(record["data"])
            event = data.get("Event", {})
            system = event.get("System", {})
            
            tc = system.get("TimeCreated", {})
            timestamp = tc.get("#attributes", {}).get("SystemTime", "") if isinstance(tc, dict) else ""
            
            eid_raw = system.get("EventID", "")
            if isinstance(eid_raw, dict):
                event_id = str(eid_raw.get("#text", eid_raw.get("Qualifiers", "")))
            else:
                event_id = str(eid_raw)
            
            channel = system.get("Channel", channel_hint)
            computer = system.get("Computer", "")
            
            prov = system.get("Provider", {})
            provider = prov.get("#attributes", {}).get("Name", "") if isinstance(prov, dict) else ""
            
            level = str(system.get("Level", ""))
            task = str(system.get("Task", ""))
            opcode = str(system.get("Opcode", ""))
            
            ex = system.get("Execution", {})
            if isinstance(ex, dict):
                attrs = ex.get("#attributes", ex)
                pid = str(attrs.get("ProcessID", ""))
                tid = str(attrs.get("ThreadID", ""))
            else:
                pid = ""
                tid = ""
            
            rows.append({
                "timestamp": timestamp,
                "event_id": event_id,
                "channel": channel,
                "computer": computer,
                "provider": provider,
                "level": level,
                "task": task,
                "opcode": opcode,
                "process_id": pid,
                "thread_id": tid,
                "label": 0
            })
        except Exception as e:
            errors += 1
            if errors <= 3:
                print(f"  Error: {e}")
    return rows, errors

print("Parsing baseline_security.evtx...")
sec_rows, sec_err = parse_evtx_file(os.path.join(BASE, "baseline_security.evtx"), "Security")
print(f"  {len(sec_rows)} events, {sec_err} errors")

print("Parsing baseline_system.evtx...")
sys_rows, sys_err = parse_evtx_file(os.path.join(BASE, "baseline_system.evtx"), "System")
print(f"  {len(sys_rows)} events, {sys_err} errors")

all_rows = sec_rows + sys_rows
print(f"Total: {len(all_rows)} benign events")

with open(OUT, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerows(all_rows)

size_mb = os.path.getsize(OUT) / (1024 * 1024)
print(f"Written to {OUT} ({size_mb:.1f} MB)")

# Quick stats
from collections import Counter
eids = Counter(r["event_id"] for r in all_rows)
print(f"Top 10 EventIDs: {eids.most_common(10)}")
channels = Counter(r["channel"] for r in all_rows)
print(f"Channels: {dict(channels)}")
