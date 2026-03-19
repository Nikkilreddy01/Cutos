"""Quick Redpanda topic offset check"""
import urllib.request, urllib.parse, json
CH = "http://localhost:8123"
creds = "user=clif_admin&password=" + urllib.parse.quote("Cl1f_Ch@ngeM3_2026!")

# Check consumer logs
import subprocess, sys
result = subprocess.run(["docker","logs","clif-consumer","--tail","20"], capture_output=True, text=True, timeout=10)
print("=== consumer-1 last 20 logs ===")
print(result.stdout[-500:] if result.stdout else "(no stdout)")
print(result.stderr[-500:] if result.stderr else "(no stderr)")

result2 = subprocess.run(["docker","logs","clif-consumer-2","--tail","20"], capture_output=True, text=True, timeout=10)
print("\n=== consumer-2 last 20 logs ===")
print(result2.stdout[-500:] if result2.stdout else "(no stdout)")
print(result2.stderr[-500:] if result2.stderr else "(no stderr)")

# Check vector health
result3 = subprocess.run(["docker","logs","clif-vector","--tail","20"], capture_output=True, text=True, timeout=10)
print("\n=== vector last 20 logs ===")
print(result3.stdout[-500:] if result3.stdout else "(no stdout)")
print(result3.stderr[-500:] if result3.stderr else "(no stderr)")

# Check rpk topic offsets
result4 = subprocess.run(["docker","exec","clif-redpanda01","rpk","topic","list"], capture_output=True, text=True, timeout=10)
print("\n=== rpk topic list ===")
print(result4.stdout)
