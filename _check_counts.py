#!/usr/bin/env python3
"""Quick CH count check."""
import subprocess, sys

def q(sql):
    r = subprocess.run(
        ["docker", "exec", "clif-clickhouse01", "clickhouse-client",
         "--user", "clif_admin", "--password", "Cl1f_Ch@ngeM3_2026!",
         "--query", sql],
        capture_output=True, text=True, timeout=30
    )
    return r.stdout.strip()

raw = int(q("SELECT count() FROM clif_logs.raw_logs"))
sec = int(q("SELECT count() FROM clif_logs.security_events"))
net = int(q("SELECT count() FROM clif_logs.network_events"))
total = raw + sec + net
print(f"RAW={raw:,}  SEC={sec:,}  NET={net:,}  TOTAL={total:,}  (target=100,000)")

# Check triage/hunter/verifier
try:
    tri = q("SELECT count() FROM clif_logs.triage_scores")
    print(f"TRIAGE_SCORES={tri}")
except: pass
try:
    hunt = q("SELECT count() FROM clif_logs.hunter_investigations")
    print(f"HUNTER_INVESTIGATIONS={hunt}")
except: pass
try:
    ver = q("SELECT count() FROM clif_logs.verifier_results")
    print(f"VERIFIER_RESULTS={ver}")
except: pass

# Source_ip coverage
try:
    ip_stats = q("SELECT countIf(source_ip != '') as has_ip, countIf(source_ip = '') as no_ip, count() as total FROM clif_logs.triage_scores")
    print(f"TRIAGE source_ip stats: {ip_stats}")
except: pass
