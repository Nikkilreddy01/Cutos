"""RE-FIX CIC-IDS2018: Change 0→-1 in Flow Byts/s and Flow Pkts/s where
our previous fix_ids2018_nan.py had replaced NaN/Inf with 0.

Strategy: In Flow Byts/s, 0 is rarely valid (every flow has at least 1 packet
with bytes). In Flow Pkts/s, 0 means 0 packets/sec which is impossible for a
detected flow. So ALL zeros in these 2 columns are either:
  (a) Our artificial NaN/Inf→0 replacements (vast majority)
  (b) Genuinely broken data that should also be marked as -1 sentinel
Either way, -1 is the correct value.

Sentinel -1 means: "flow rate could not be calculated (burst/missing)"
"""
import os
import sys

BASE = r"C:\CLIF\agents\Data\Latest_Dataset\10_IDS_IPS\CIC-IDS2018"

files = sorted(f for f in os.listdir(BASE) if f.endswith(".csv"))

for fname in files:
    fpath = os.path.join(BASE, fname)
    tmppath = fpath + ".tmp"
    
    # Read header to find column indices
    with open(fpath, "r", encoding="utf-8") as f:
        header = f.readline()
    
    cols = header.strip().split(",")
    try:
        byts_idx = cols.index("Flow Byts/s")
        pkts_idx = cols.index("Flow Pkts/s")
    except ValueError:
        print(f"SKIP {fname} — missing expected columns")
        continue
    
    fixed_byts = 0
    fixed_pkts = 0
    total = 0
    
    with open(fpath, "r", encoding="utf-8") as fin, \
         open(tmppath, "w", encoding="utf-8") as fout:
        # Write header as-is
        fout.write(header)
        
        for line in fin:
            if line.startswith("Flow") or line.startswith("Dst"):
                # Skip if accidentally a header line
                if "Flow Byts/s" in line:
                    continue
            
            total += 1
            parts = line.split(",")
            if len(parts) <= max(byts_idx, pkts_idx):
                fout.write(line)
                continue
            
            changed = False
            # Fix Flow Byts/s
            val = parts[byts_idx].strip()
            if val == "0" or val == "0.0":
                parts[byts_idx] = "-1"
                fixed_byts += 1
                changed = True
            
            # Fix Flow Pkts/s
            val = parts[pkts_idx].strip()
            if val == "0" or val == "0.0":
                parts[pkts_idx] = "-1"
                fixed_pkts += 1
                changed = True
            
            if changed:
                fout.write(",".join(parts))
            else:
                fout.write(line)
    
    # Replace original with fixed
    os.replace(tmppath, fpath)
    
    if fixed_byts > 0 or fixed_pkts > 0:
        print(f"{fname}: {total:,} rows | Flow Byts/s: {fixed_byts:,} zeros→-1 | Flow Pkts/s: {fixed_pkts:,} zeros→-1")
    else:
        print(f"{fname}: {total:,} rows | clean (no zeros to fix)")

print("\nDONE — sentinel -1 = 'flow rate unknown (burst/instantaneous or missing)'")
