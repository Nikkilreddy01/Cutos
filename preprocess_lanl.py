"""
LANL auth.txt.gz Streaming Preprocessor
Streams through ~70GB uncompressed data without extracting to disk.
Keeps ALL red team (attack) events + a sampled subset of normal events.
Splits into syslog (SSH/interactive) and AD (Kerberos/NTLM/Network) categories.

Output: 
  01_Syslog/lanl_auth_syslog.csv   (interactive/SSH auth events)
  04_Active_Directory/lanl_auth_ad.csv (Kerberos/NTLM/Network auth events)
"""
import gzip
import csv
import os
import sys
import time
import random

# ========== CONFIGURATION ==========
AUTH_GZ_PATH = r"D:\auth.txt.gz"
REDTEAM_PATH = r"C:\CLIF\agents\Data\Latest_Dataset\01_Syslog\redteam.txt"
OUTPUT_SYSLOG = r"C:\CLIF\agents\Data\Latest_Dataset\01_Syslog\lanl_auth_syslog.csv"
OUTPUT_AD = r"C:\CLIF\agents\Data\Latest_Dataset\04_Active_Directory\lanl_auth_ad.csv"

# Sampling: keep this many normal events per category (approx)
TARGET_NORMAL_SYSLOG = 200_000
TARGET_NORMAL_AD = 500_000

# Reservoir sampling seed for reproducibility
random.seed(42)

# LANL auth.txt columns
HEADER = ["time", "src_user", "dst_user", "src_computer", "dst_computer",
          "auth_type", "logon_type", "auth_orientation", "status"]

# Auth types that map to AD (Kerberos, NTLM, Negotiate = AD authentication)
AD_AUTH_TYPES = {"Kerberos", "NTLM", "Negotiate"}
# Logon types that map to syslog/interactive
SYSLOG_LOGON_TYPES = {"Interactive", "RemoteInteractive", "CachedInteractive", "Unlock"}
# Everything else (Network, Service, Batch, etc.) goes to AD

# ========== LOAD RED TEAM EVENTS ==========
print("Loading red team events...")
redteam_keys = set()
with open(REDTEAM_PATH, "r") as f:
    for line in f:
        parts = line.strip().split(",")
        if len(parts) == 4:
            t, user, src_comp, dst_comp = parts
            # Match key: time + src_user + src_computer + dst_computer
            redteam_keys.add((t, user, src_comp, dst_comp))

# Also build time-only set for broader matching
redteam_times = set(k[0] for k in redteam_keys)
# And user set
redteam_users = set(k[1] for k in redteam_keys)

print(f"  {len(redteam_keys)} red team events loaded")
print(f"  {len(redteam_times)} unique timestamps, {len(redteam_users)} unique attackers")
print(f"  Time range: {min(int(t) for t in redteam_times)} - {max(int(t) for t in redteam_times)}")

# ========== STREAMING PASS ==========
print(f"\nStreaming through {AUTH_GZ_PATH}...")
print("This will take a while (processing ~1 billion rows)...")

# Counters
total_lines = 0
attack_syslog = 0
attack_ad = 0
normal_syslog_seen = 0
normal_ad_seen = 0

# Reservoir sampling buffers for normal events
syslog_reservoir = []  # will hold up to TARGET_NORMAL_SYSLOG items
ad_reservoir = []      # will hold up to TARGET_NORMAL_AD items

# Attack events (kept unconditionally)
syslog_attacks = []
ad_attacks = []

# Failed auth events near red team times (suspicious, keep all)
suspicious_events = []

start_time = time.time()
last_report = start_time

with gzip.open(AUTH_GZ_PATH, "rt", encoding="utf-8") as f:
    for line in f:
        total_lines += 1
        
        # Progress report every 10M lines
        if total_lines % 10_000_000 == 0:
            elapsed = time.time() - start_time
            rate = total_lines / elapsed
            print(f"  {total_lines/1_000_000:.0f}M lines | "
                  f"{rate/1_000_000:.2f}M/s | "
                  f"attacks: {attack_syslog+attack_ad} | "
                  f"normal sampled: {len(syslog_reservoir)+len(ad_reservoir)} | "
                  f"elapsed: {elapsed:.0f}s")
        
        parts = line.strip().split(",")
        if len(parts) != 9:
            continue
        
        t, src_user, dst_user, src_comp, dst_comp, auth_type, logon_type, orient, status = parts
        
        # Determine category: syslog or AD
        is_syslog = logon_type in SYSLOG_LOGON_TYPES
        # is_ad = everything else (Network, Service, Batch, NewCredentials, etc.)
        
        # Check if this is a red team (attack) event
        # Match: time + src_user (from auth) matches redteam's user + src_comp + dst_comp
        is_attack = False
        # Exact match: redteam has (time, user, src_computer, dst_computer)
        # auth.txt src_user format: "U620@DOM1", redteam user format: "U620@DOM1"
        redteam_key = (t, src_user, src_comp, dst_comp)
        if redteam_key in redteam_keys:
            is_attack = True
        
        # Also flag failed auth from known attacker users around attack times
        is_suspicious = False
        if not is_attack and t in redteam_times and src_user in redteam_users:
            is_suspicious = True
        
        row = [t, src_user, dst_user, src_comp, dst_comp, auth_type, logon_type, orient, status]
        
        if is_attack:
            if is_syslog:
                syslog_attacks.append(row)
                attack_syslog += 1
            else:
                ad_attacks.append(row)
                attack_ad += 1
        elif is_suspicious:
            suspicious_events.append(row)
        else:
            # Normal event — reservoir sample
            if is_syslog:
                normal_syslog_seen += 1
                if len(syslog_reservoir) < TARGET_NORMAL_SYSLOG:
                    syslog_reservoir.append(row)
                else:
                    # Reservoir sampling: replace with probability TARGET/seen
                    j = random.randint(0, normal_syslog_seen - 1)
                    if j < TARGET_NORMAL_SYSLOG:
                        syslog_reservoir[j] = row
            else:
                normal_ad_seen += 1
                if len(ad_reservoir) < TARGET_NORMAL_AD:
                    ad_reservoir.append(row)
                else:
                    j = random.randint(0, normal_ad_seen - 1)
                    if j < TARGET_NORMAL_AD:
                        ad_reservoir[j] = row

elapsed = time.time() - start_time
print(f"\n{'='*60}")
print(f"STREAMING COMPLETE")
print(f"{'='*60}")
print(f"Total lines processed: {total_lines:,}")
print(f"Time: {elapsed:.0f}s ({total_lines/elapsed/1_000_000:.2f}M lines/s)")
print(f"\nAttack events found:")
print(f"  Syslog attacks: {attack_syslog}")
print(f"  AD attacks: {attack_ad}")
print(f"  Suspicious (near attacks): {len(suspicious_events)}")
print(f"\nNormal events sampled:")
print(f"  Syslog normal: {len(syslog_reservoir):,} (from {normal_syslog_seen:,} total)")
print(f"  AD normal: {len(ad_reservoir):,} (from {normal_ad_seen:,} total)")

# Split suspicious events into syslog/AD
susp_syslog = [r for r in suspicious_events if r[6] in SYSLOG_LOGON_TYPES]
susp_ad = [r for r in suspicious_events if r[6] not in SYSLOG_LOGON_TYPES]

# ========== WRITE OUTPUT ==========
HEADER_OUT = HEADER + ["label"]

# Syslog output
print(f"\nWriting {OUTPUT_SYSLOG}...")
with open(OUTPUT_SYSLOG, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(HEADER_OUT)
    for row in syslog_attacks:
        w.writerow(row + ["attack"])
    for row in susp_syslog:
        w.writerow(row + ["suspicious"])
    for row in syslog_reservoir:
        w.writerow(row + ["normal"])
syslog_total = attack_syslog + len(susp_syslog) + len(syslog_reservoir)
print(f"  Written: {syslog_total:,} rows (attack={attack_syslog}, suspicious={len(susp_syslog)}, normal={len(syslog_reservoir):,})")

# AD output
print(f"\nWriting {OUTPUT_AD}...")
with open(OUTPUT_AD, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(HEADER_OUT)
    for row in ad_attacks:
        w.writerow(row + ["attack"])
    for row in susp_ad:
        w.writerow(row + ["suspicious"])
    for row in ad_reservoir:
        w.writerow(row + ["normal"])
ad_total = attack_ad + len(susp_ad) + len(ad_reservoir)
print(f"  Written: {ad_total:,} rows (attack={attack_ad}, suspicious={len(susp_ad)}, normal={len(ad_reservoir):,})")

print(f"\nDONE. Total output: {syslog_total + ad_total:,} rows from {total_lines:,} input lines ({(syslog_total+ad_total)/total_lines*100:.4f}%)")
