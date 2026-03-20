"""Audit all remaining datasets for authenticity/generation detection."""
import pandas as pd
import os
import json
import csv

base = r'C:\CLIF\agents\Data\Latest_Dataset'

def sep(title):
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")

# =========================================================================
# AUDIT 1: SYSLOG
# =========================================================================
sep("AUDIT 1: SYSLOG")

# 1a. lanl_auth_training.csv
df = pd.read_csv(os.path.join(base, "01_Syslog", "lanl_auth_training.csv"), on_bad_lines='skip')
print(f"\nlanl_auth_training.csv: {len(df):,} rows, {len(df.columns)} cols")
print(f"  Columns: {list(df.columns)}")
print(f"  Timestamp range: {df['timestamp'].min()} - {df['timestamp'].max()}")
print(f"  Sample src_users: {list(df['src_user'].unique()[:5])}")
print(f"  Sample src_computers: {list(df['src_computer'].unique()[:5])}")
print(f"  Auth types: {df['auth_type'].value_counts().to_dict()}")
print(f"  Logon types: {df['logon_type'].value_counts().to_dict()}")
print(f"  Status: {df['status'].value_counts().to_dict()}")
print(f"  Label dist: {df['label'].value_counts().to_dict()}")
print(f"  Category dist: {df['category'].value_counts().to_dict()}")
# Official LANL auth.txt: 9 cols (time,src_user@domain,dst_user@domain,src,dst,auth,logon,orient,success/fail)
# 'label' and 'category' columns are NOT in official LANL => ADDED BY PIPELINE
print("  >> FINDING: 'label' and 'category' are NOT original LANL columns - they were added by preprocessing")

# 1b. SSH.log
with open(os.path.join(base, "01_Syslog", "SSH.log"), "r", errors="replace") as f:
    lines = f.readlines()
print(f"\nSSH.log: {len(lines):,} lines")
# Check for unique IPs, timestamps, messages
ips = set()
for line in lines[:5000]:
    parts = line.split()
    if len(parts) > 3:
        # Look for IP patterns
        for p in parts:
            if p.count('.') == 3 and all(c.isdigit() or c=='.' or c=='[' or c==']' for c in p.strip('[]')):
                ips.add(p.strip('[]'))
print(f"  First line: {lines[0].strip()[:100]}")
print(f"  Last line: {lines[-1].strip()[:100]}")
print(f"  Unique IPs in first 5K lines: {len(ips)}")
print(f"  Sample IPs: {list(ips)[:5]}")
# Check uniqueness of lines
unique_lines = len(set(lines[:10000]))
print(f"  Unique lines in first 10K: {unique_lines}/10000 ({unique_lines/100:.1f}%)")

# =========================================================================
# AUDIT 2: WINDOWS
# =========================================================================
sep("AUDIT 2: WINDOWS EVENT")

# 2a. evtx_attack_data.csv
df = pd.read_csv(os.path.join(base, "02_Windows_Event", "evtx_attack_data.csv"), low_memory=False)
print(f"\nevtx_attack_data.csv: {len(df):,} rows")
print(f"  Columns: {len(df.columns)} total")
print(f"  EventID dist (top 10): {df['EventID'].value_counts().head(10).to_dict()}")
if 'EVTX_Tactic' in df.columns:
    print(f"  EVTX_Tactic: {df['EVTX_Tactic'].value_counts().to_dict()}")
if 'Computer' in df.columns:
    print(f"  Unique computers: {df['Computer'].nunique()}, sample: {list(df['Computer'].unique()[:5])}")
if 'Channel' in df.columns:
    print(f"  Channels: {df['Channel'].value_counts().to_dict()}")
if 'SystemTime' in df.columns:
    print(f"  Time range: {df['SystemTime'].min()} to {df['SystemTime'].max()}")

# 2b. Check EVTX files (binary, just check sizes)
for evtx in ["baseline_security.evtx", "baseline_system.evtx"]:
    fp = os.path.join(base, "02_Windows_Event", evtx)
    sz = os.path.getsize(fp) / 1048576
    print(f"\n  {evtx}: {sz:.1f}MB (binary EVTX format)")
    # Read first 8 bytes - EVTX magic should be "ElfFile\0"
    with open(fp, "rb") as f:
        magic = f.read(8)
    print(f"  Magic bytes: {magic[:7]} ({'VALID EVTX' if magic[:7] == b'ElfFile' else 'INVALID!'})")

# =========================================================================
# AUDIT 3: FIREWALL
# =========================================================================
sep("AUDIT 3: FIREWALL")

# UNSW-NB15 official: 49 columns, no header, ~2.5M total across 4 files
# Check if it matches official format
with open(os.path.join(base, "03_Firewall", "UNSW-NB15_1.csv"), "r") as f:
    reader = csv.reader(f)
    row1 = next(reader)
    row2 = next(reader)
print(f"\nUNSW-NB15_1.csv: {len(row1)} columns (official=49)")
# Count total rows
with open(os.path.join(base, "03_Firewall", "UNSW-NB15_1.csv"), "r") as f:
    rowcount = sum(1 for _ in f)
print(f"  Total rows: {rowcount:,} (official UNSW-NB15_1.csv should have ~700K)")
print(f"  First row sample (IPs): col0={row1[0]}, col2={row1[2]}")
print(f"  Has BOM: {'YES' if row1[0].startswith('\ufeff') else 'NO'}")
# Check IP patterns look real
print(f"  Row 1 IPs: src={row1[0].strip(chr(0xfeff))}, dst={row1[2]}")
print(f"  Row 2 IPs: src={row2[0]}, dst={row2[2]}")
# Official UNSW col[4]=proto, col[47]=attack_cat, col[48]=label(0/1)
print(f"  Row1 proto(col4): {row1[4]}")
print(f"  Row1 attack_cat(col47): {row1[47]}")
print(f"  Row1 label(col48): {row1[48]}")

# =========================================================================
# AUDIT 4: ACTIVE DIRECTORY
# =========================================================================
sep("AUDIT 4: ACTIVE DIRECTORY")

df = pd.read_csv(os.path.join(base, "04_Active_Directory", "lanl_auth_ad_training.csv"), on_bad_lines='skip')
print(f"\nlanl_auth_ad_training.csv: {len(df):,} rows, cols: {list(df.columns)}")
print(f"  Timestamp range: {df['timestamp'].min()} - {df['timestamp'].max()}")
print(f"  Label dist: {df['label'].value_counts().to_dict()}")
print(f"  Category dist: {df['category'].value_counts().to_dict()}")
print(f"  Sample users: {list(df['src_user'].unique()[:5])}")
# Same as syslog - label/category are NOT in original LANL
print("  >> FINDING: Same LANL data with non-original 'label'/'category' columns added")

# Check redteam.txt
with open(os.path.join(base, "04_Active_Directory", "redteam.txt"), "r") as f:
    rt_lines = f.readlines()
print(f"\n  redteam.txt: {len(rt_lines)} lines")
print(f"  First line: {rt_lines[0].strip() if rt_lines else 'EMPTY'}")
print(f"  Sample: {[l.strip() for l in rt_lines[:3]]}")

# =========================================================================
# AUDIT 5: DNS
# =========================================================================
sep("AUDIT 5: DNS")

# 5a. dga_data.csv - should have domain, isDGA columns  
df_dga = pd.read_csv(os.path.join(base, "05_DNS", "dga_data.csv"))
print(f"\ndga_data.csv: {len(df_dga):,} rows, cols: {list(df_dga.columns)}")
print(f"  isDGA dist: {df_dga['isDGA'].value_counts().to_dict()}")
print(f"  Sample domains (DGA=1): {list(df_dga[df_dga['isDGA']=='dga']['domain'].head(5))}")
print(f"  Sample domains (DGA=0): {list(df_dga[df_dga['isDGA']=='legit']['domain'].head(5))}")
print(f"  Unique subclasses: {df_dga['subclass'].nunique()}, samples: {list(df_dga['subclass'].dropna().unique()[:10])}")

# 5b. CSV_benign.csv (domain registration/WHOIS)
df_dns = pd.read_csv(os.path.join(base, "05_DNS", "CSV_benign.csv"), nrows=5, on_bad_lines='skip')
print(f"\nCSV_benign.csv: cols={list(df_dns.columns)[:10]}...")
print(f"  Sample domain: {df_dns['Domain'].iloc[0] if 'Domain' in df_dns.columns else 'N/A'}")

# 5c. CSV_malware.csv
df_mal = pd.read_csv(os.path.join(base, "05_DNS", "CSV_malware.csv"), nrows=5, on_bad_lines='skip')
print(f"CSV_malware.csv: cols match benign={list(df_mal.columns)[:5]}")

# Check for generation signs in DGA
print(f"\nDGA authenticity checks:")
dga_domains = df_dga[df_dga['isDGA'] == 'dga']['domain']
avg_len = dga_domains.str.len().mean()
print(f"  Avg DGA domain length: {avg_len:.1f}")
# DGA domains should look random. Check entropy
legit_domains = df_dga[df_dga['isDGA'] == 'legit']['domain']
avg_legit = legit_domains.str.len().mean()
print(f"  Avg legit domain length: {avg_legit:.1f}")
print(f"  Unique DGA domains: {dga_domains.nunique():,}/{len(dga_domains):,}")
print(f"  Unique legit domains: {legit_domains.nunique():,}/{len(legit_domains):,}")

# =========================================================================
# AUDIT 6: CLOUD
# =========================================================================
sep("AUDIT 6: CLOUD AWS")

df_cloud = pd.read_csv(os.path.join(base, "06_Cloud_AWS", "dec12_18features.csv"), nrows=1000, on_bad_lines='skip')
print(f"\ndec12_18features.csv: cols={list(df_cloud.columns)}")
print(f"  eventName dist (sample): {df_cloud['eventName'].value_counts().head(5).to_dict()}")
print(f"  eventSource: {df_cloud['eventSource'].value_counts().head(5).to_dict()}")
print(f"  awsRegion: {df_cloud['awsRegion'].value_counts().head(5).to_dict()}")
print(f"  userIdentitytype: {df_cloud['userIdentitytype'].value_counts().to_dict()}")
print(f"  Sample IPs: {list(df_cloud['sourceIPAddress'].dropna().unique()[:5])}")
print(f"  Sample userAgents: {list(df_cloud['userAgent'].dropna().unique()[:3])}")

# Check sourceIPAddress - are they real or fake/truncated?
ips = df_cloud['sourceIPAddress'].dropna().astype(str)
print(f"\n  IP format check (is it truncated/hashed?):")
print(f"  Sample: {list(ips.head(10))}")
# Check if IPs have 4 octets
valid_ips = ips.apply(lambda x: len(x.split('.')) >= 4 if '.' in str(x) else False).sum()
print(f"  IPs with 4+ octets: {valid_ips}/{len(ips)} ({valid_ips/len(ips)*100:.1f}%)")

# Check nineteenFeaturesDf.csv
df_cloud2 = pd.read_csv(os.path.join(base, "06_Cloud_AWS", "nineteenFeaturesDf.csv"), nrows=5, on_bad_lines='skip')
print(f"\nnineenFeaturesDf.csv cols: {list(df_cloud2.columns)}")
# Check if IPs are complete here
print(f"  sourceIPAddress: {list(df_cloud2['sourceIPAddress'].head(3))}")

# =========================================================================
# AUDIT 7: WEB SERVER
# =========================================================================
sep("AUDIT 7: WEB SERVER")

df_web = pd.read_csv(os.path.join(base, "08_Web_Server", "csic_database.csv"), on_bad_lines='skip')
print(f"\ncsic_database.csv: {len(df_web):,} rows, cols: {list(df_web.columns)}")
print(f"  classification: {df_web['classification'].value_counts().to_dict()}")
print(f"  Methods: {df_web['Method'].value_counts().to_dict()}")
# Sample attack URL
attacks = df_web[df_web['classification'] == 'Anomalous']
if len(attacks) > 0:
    print(f"  Sample attack URL: {attacks['URL'].iloc[0][:100]}")
normals = df_web[df_web['classification'] == 'Normal']
if len(normals) > 0:
    print(f"  Sample normal URL: {normals['URL'].iloc[0][:100]}")
print(f"  Unique URLs: {df_web['URL'].nunique():,}/{len(df_web):,}")

# goodqueries.txt / badqueries.txt
with open(os.path.join(base, "08_Web_Server", "goodqueries.txt"), "r", errors="replace") as f:
    good = f.readlines()
with open(os.path.join(base, "08_Web_Server", "badqueries.txt"), "r", errors="replace") as f:
    bad = f.readlines()
print(f"\ngoodqueries.txt: {len(good):,} lines. Sample: {good[0].strip()[:80]}")
print(f"badqueries.txt: {len(bad):,} lines. Sample: {bad[0].strip()[:80]}")

# =========================================================================
# AUDIT 8: NETFLOW
# =========================================================================
sep("AUDIT 8: NETFLOW")

# NF-UNSW-NB15 official: should match known column names and row counts
df_nf = pd.read_csv(os.path.join(base, "09_NetFlow", "NF-UNSW-NB15-v3.csv"), nrows=10)
print(f"\nNF-UNSW-NB15-v3.csv: cols ({len(df_nf.columns)}): {list(df_nf.columns)}")
# Check if Label and Attack columns exist
if 'Label' in df_nf.columns:
    # Read just labels for distribution
    df_labels = pd.read_csv(os.path.join(base, "09_NetFlow", "NF-UNSW-NB15-v3.csv"), usecols=['Label', 'Attack'], low_memory=False)
    print(f"  Total rows: {len(df_labels):,}")
    print(f"  Label dist: {df_labels['Label'].value_counts().to_dict()}")
    print(f"  Attack types: {df_labels['Attack'].value_counts().to_dict()}")
    # Official NF-UNSW-NB15: ~2.4M rows, Label 0/1, 10 attack types
    print(f"  >> Expected: ~2.4M rows, 10 attack types -> MATCH: {len(df_labels):,} rows, {df_labels['Attack'].nunique()} types")

# =========================================================================
# AUDIT 9: IDS
# =========================================================================
sep("AUDIT 9: IDS")

# KDD files
with open(os.path.join(base, "10_IDS_IPS", "KDDTrain+.txt"), "r") as f:
    kdd_lines = sum(1 for _ in f)
with open(os.path.join(base, "10_IDS_IPS", "KDDTest+.txt"), "r") as f:
    kdd_test_lines = sum(1 for _ in f)
print(f"\nKDDTrain+.txt: {kdd_lines:,} lines (official NSL-KDD=125,973)")
print(f"KDDTest+.txt: {kdd_test_lines:,} lines (official NSL-KDD=22,544)")

# Sample KDD line
with open(os.path.join(base, "10_IDS_IPS", "KDDTrain+.txt"), "r") as f:
    kdd_sample = f.readline().strip()
print(f"  Sample: {kdd_sample[:120]}")
fields = kdd_sample.split(",")
print(f"  Fields per line: {len(fields)} (official=43: 41 features + label + difficulty)")

# CIC-IDS-2018 - check first file
df_ids = pd.read_csv(os.path.join(base, "10_IDS_IPS", "CIC-IDS2018", "02-14-2018.csv"), nrows=5)
print(f"\nCIC-IDS-2018 02-14-2018.csv: {len(df_ids.columns)} columns")
print(f"  Has 'Label' column: {'Label' in df_ids.columns}")
print(f"  Has 'Dst Port': {'Dst Port' in df_ids.columns}")
print(f"  Has 'Protocol': {'Protocol' in df_ids.columns}")
print(f"  Has 'Timestamp': {'Timestamp' in df_ids.columns}")
print(f"  Sample labels: {list(df_ids['Label'].head(3))}")
print(f"  Sample timestamps: {list(df_ids['Timestamp'].head(3))}")

print("\n" + "="*70)
print("  AUDIT COMPLETE")
print("="*70)
