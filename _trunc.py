import urllib.request, sys
tables = ["raw_logs","security_events","process_events","network_events","triage_scores","verifier_results"]
url = "http://localhost:8123/?user=clif_admin&password=Cl1f_Ch%40ngeM3_2026!&database=clif_logs"
for t in tables:
    try:
        req = urllib.request.Request(url, data=f"TRUNCATE TABLE {t}".encode())
        resp = urllib.request.urlopen(req, timeout=10)
        print(f"OK: {t}")
    except Exception as e:
        print(f"ERR: {t} -> {e}")
# verify
print("\n--- Verify counts ---")
for t in tables:
    try:
        req = urllib.request.Request(url, data=f"SELECT count() FROM {t}".encode())
        resp = urllib.request.urlopen(req, timeout=10)
        cnt = resp.read().decode().strip()
        print(f"  {t}: {cnt}")
    except Exception as e:
        print(f"  {t}: ERROR {e}")
print("DONE")
