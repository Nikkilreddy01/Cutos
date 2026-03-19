import urllib.request, urllib.parse
CH = "http://localhost:8123"
creds = "user=clif_admin&password=" + urllib.parse.quote("Cl1f_Ch@ngeM3_2026!")
tables = ["raw_logs","security_events","process_events","network_events",
          "templated_logs","triage_scores","hunter_results","verifier_results","merkle_entries"]
total = 0
for t in tables:
    q = f"SELECT count() FROM clif_logs.{t}"
    try:
        r = urllib.request.urlopen(urllib.request.Request(f"{CH}/?{creds}", data=q.encode()))
        c = int(r.read().decode().strip())
    except Exception as e:
        c = 0
        print(f"  {t:30s} ERROR: {e}")
        continue
    if c > 0:
        total += c
    print(f"  {t:30s} {c:>12,}")
print(f"  {'TOTAL':30s} {total:>12,}")
