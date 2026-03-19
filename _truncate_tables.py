"""Truncate CLIF ingestion tables for a clean EPS test."""
import urllib.request, urllib.parse
CH = "http://localhost:8123"
creds = "user=clif_admin&password=" + urllib.parse.quote("Cl1f_Ch@ngeM3_2026!")

tables = [
    "raw_logs", "security_events", "process_events", "network_events",
    "triage_scores", "verifier_results",
]

for t in tables:
    q = f"TRUNCATE TABLE IF EXISTS clif_logs.{t}"
    try:
        r = urllib.request.urlopen(urllib.request.Request(f"{CH}/?{creds}", data=q.encode()))
        print(f"  TRUNCATED  {t}")
    except Exception as e:
        print(f"  SKIP       {t}  ({e})")

# Verify
print()
total = 0
for t in tables:
    q = f"SELECT count() FROM clif_logs.{t}"
    try:
        r = urllib.request.urlopen(urllib.request.Request(f"{CH}/?{creds}", data=q.encode()))
        c = int(r.read().decode().strip())
    except Exception:
        c = -1
    total += max(c, 0)
    print(f"  {t:30s} {c:>12,}")
print(f"  {'TOTAL':30s} {total:>12,}")
