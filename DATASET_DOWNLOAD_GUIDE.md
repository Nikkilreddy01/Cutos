# CLIF v8 Dataset Download & Preparation Guide

> **Goal**: Genuine, labeled datasets for all 10 log types before designing features.
> **Last audit**: March 20, 2026 — all files verified for authenticity. Corrupted/preprocessed files deleted.

---

## SUMMARY TABLE (POST-AUDIT)

| # | Log Type | Have (Genuine) | Deleted (Bad) | Action Needed | Priority |
|---|----------|---------------|---------------|---------------|----------|
| 1 | Syslog | SSH.log (655K), Loghub Linux/OpenSSH | `lanl_auth_training.csv` (preprocessed) | **Download LANL auth.txt.gz** | HIGH |
| 2 | Windows Event | OTRF (577MB) + 2 EVTX (40MB) + attack CSV | — | Extract zips + parse EVTX | MEDIUM |
| 3 | Firewall | UNSW-NB15_1.csv (700K rows) ✅ | — | Add header row + strip BOM | LOW |
| 4 | Active Directory | redteam.txt (749 lines) only | `lanl_auth_ad_training.csv` (preprocessed) | **Download LANL auth.txt.gz** (shared w/ syslog) | HIGH |
| 5 | DNS | DGA (160K) + CIC-Bell exfil (1M+) | 4 corrupted WHOIS CSVs (273MB) | **Download WHOIS dataset properly** | MEDIUM |
| 6 | Cloud AWS | nineteenFeaturesDf.csv (1.9M, unlabeled) + Stratus patterns | `dec12_18features.csv` (truncated) | **Download labeled cloud dataset** | **CRITICAL** |
| 7 | Kubernetes | EMPTY (0 files) | All synthetic (prev deleted) | **Download real K8s audit logs** | **CRITICAL** |
| 8 | Web Server | goodqueries.txt (1.29M) + badqueries.txt (48K) + Apache logs | `csic_database.csv` (re-saved w/ wrong labels) | **Re-download CSIC 2010 original** | HIGH |
| 9 | NetFlow | NF-UNSW-NB15-v3.csv (2.37M rows) ✅ | — | Already sufficient | NONE |
| 10 | IDS/IPS | CIC-IDS-2018 (6.5GB) + NSL-KDD (148K) ✅ | — | Integrate into pipeline | NONE |

**Bottom line**: 3 categories ready (3, 9, 10). 1 needs processing only (2). **6 need downloads** (1, 4, 5, 6, 7, 8).

---

## DETAILED PER-TYPE ANALYSIS

---

### 1. SYSLOG — DOWNLOAD NEEDED

**What you have now (post-audit):**
- `SSH.log` (70MB, 655K lines) — **GENUINE**: Kaggle SSH-Loghub dataset from university lab "LabSZ". All lines from single host. 443K failed logins, 182 accepted. Real brute-force data.
- `Linux.log` (2.2MB) — Linux kernel/system log
- `OpenSSH_2k.log` (220KB) — Small structured sample from LogHub
- `loghub-linux/` — Small Linux syslog sample (211KB)
- `redteam.txt` (22KB, 749 lines) — Genuine LANL red team ground truth

**What was DELETED:**
- `lanl_auth_training.csv` — Was a tiny 0.07% curated subset of LANL (709K of 1.05 billion) with pipeline-generated `label` and `category` columns (`temporal_normal`, `entity_diverse`, `attack_context` — these are NOT original LANL categories). 1,134 attack labels didn't match 749 redteam entries.

**What to download:**

#### OPTION A — LANL Unified Host and Network Dataset (RECOMMENDED)
- **What**: `auth.txt.gz` — the ORIGINAL 1+ billion authentication events from Los Alamos National Lab
- **Where to search**: Google `"LANL unified host and network dataset"` or search `"csr.lanl.gov/data/cyber1"`
- **Direct search**: Kaggle → search `"LANL cyber security"`
- **Size**: ~12GB compressed, ~130GB uncompressed (will need to sample)
- **Format**: CSV with 9 columns: `time,source_user@domain,destination_user@domain,source_computer,destination_computer,auth_type,logon_type,auth_orientation,success/fail`
- **Labels**: Use `redteam.txt` (you already have this) — 749 confirmed compromise events with timestamps, src_user, src_computer, dst_computer
- **Processing**: Match redteam timestamps to auth events → attack. Everything else → normal.
- **Note**: Users/computers are anonymized (User12345, Computer54321) — that's the ORIGINAL format, not corruption

#### OPTION B — Supplement with more syslog datasets
- **LogHub Collection**: Search Kaggle `"loghub"` — contains Linux, OpenSSH, Apache, HDFS, Spark, Zookeeper syslog datasets with structured parsing
- **Size**: ~500MB total for all log types
- **What you get**: Real production syslog from multiple systems with anomaly labels

---

### 2. WINDOWS EVENT — NEEDS PROCESSING (data already present)

**What you have now (all GENUINE):**
- `evtx_attack_data.csv` (4.1MB, 4,633 rows) — Real parsed EVTX attack events with 326 columns, MITRE tactics, multiple computer names
- `baseline_security.evtx` + `baseline_system.evtx` (40MB total) — Valid EVTX binary files with "ElfFile" magic bytes. These are NORMAL Windows events.
- `Security-Datasets/` (577MB, 493 files) — Genuine OTRF/Mordor attack simulations organized by MITRE ATT&CK:
  - `credential_access/` — 31 files (mimikatz, dcsync, LSASS dumps, SAM access)
  - `defense_evasion/` — 43 files
  - `lateral_movement/` — 56 files (PsExec, WMI, DCOM, WinRM)
  - `discovery/` — 15 files
  - `persistence/` — 9 files
  - `privilege_escalation/` — 3 files
  - Format: Zipped JSON with real Windows Event fields (EventID, Channel, Message, Hostname, @timestamp)

**What to do (processing only, no download needed):**
1. Install `pip install python-evtx`
2. Parse the 2 baseline EVTX files → gives **normal** Windows events
3. Extract all OTRF zip files → gives **labeled attack** Windows events (labeled by directory = MITRE tactic)
4. Combine for training

**Optional supplemental download:**
- **EVTX-ATTACK-SAMPLES** by sbousseaden
- **Where**: GitHub → search `sbousseaden/EVTX-ATTACK-SAMPLES`
- **What**: 400+ real EVTX files of Windows attack activity organized by MITRE ATT&CK
- **Size**: ~500MB
- **Why**: More attack diversity beyond what OTRF provides

---

### 3. FIREWALL — READY (just fix headers)

**What you have (GENUINE — verified IPs match official UNSW testbed):**
- `UNSW-NB15_1.csv` (161MB, 700,001 rows, 49 columns) — 19/21 source IPs match official UNSW testbed ranges (59.166.x, 149.171.x, 175.45.x, 10.40.x)

**Original 49 UNSW-NB15 column names** (from official docs):
```
srcip, sport, dstip, dsport, proto, state, dur, sbytes, dbytes, sttl, dttl, 
sloss, dloss, service, sload, dload, spkts, dpkts, swin, dwin, stcpb, dtcpb, 
smeansz, dmeansz, trans_depth, res_bdy_len, sjit, djit, stime, ltime, sintpkt, 
dintpkt, tcprtt, synack, ackdat, is_sm_ips_ports, ct_state_ttl, ct_flw_http_mthd, 
is_ftp_login, ct_ftp_cmd, ct_srv_src, ct_srv_dst, ct_dst_ltm, ct_src_ltm, 
ct_src_dport_ltm, ct_dst_sport_ltm, ct_dst_src_ltm, attack_cat, label
```

**What to do:** 
1. Add the header row above as line 1
2. Strip UTF-8 BOM from first value (`ï»¿59.166.0.0` → `59.166.0.0`)
3. `attack_cat` has: Normal, Fuzzers, Exploits, Reconnaissance, DoS, Generic, Shellcode, Backdoor, Analysis, Worms
4. `label` has binary 0/1

**No download needed**

---

### 4. ACTIVE DIRECTORY — DOWNLOAD NEEDED

**What you have now (post-audit):**
- `redteam.txt` (22KB, 749 lines) — **GENUINE**: Exact LANL red team format. This is GROUND TRUTH for labeling.

**What was DELETED:**
- `lanl_auth_ad_training.csv` — Same issue as syslog: pipeline-added `label`/`category` columns, 420K curated rows. Not original LANL format.

**What to download:**

#### OPTION A — LANL auth.txt.gz (RECOMMENDED — same download as Syslog #1)
- **One download serves BOTH Syslog (#1) AND Active Directory (#4)**
- Search Google: `"LANL unified host and network dataset"`
- The `auth.txt.gz` contains ALL auth events — filter by `auth_type` and `logon_type` to separate:
  - AD events: `Kerberos`, `NTLM`, logon types `Network`, `Batch`, `Service`
  - Syslog events: `SSH`, logon types `Interactive`, `RemoteInteractive`
- Use `redteam.txt` to label attack events in both categories

#### OPTION B — Use OTRF data you already have
- `Security-Datasets/atomic/windows/credential_access/` contains real AD Kerberos attacks:
  - Kerberoasting, DCSync, Golden Ticket, Pass-the-Hash, mimikatz LSASS dumps
- `Security-Datasets/atomic/windows/lateral_movement/` contains AD lateral movement:
  - PsExec, WMI remote execution, DCOM, WinRM
- These ARE effectively AD attack data with real EventIDs

#### OPTION C — Additional AD-specific datasets
- **Azure AD Sign-in Logs (Microsoft)**: Search Kaggle `"azure ad sign-in logs"`
  - Real Azure AD authentication logs with risk labels
  - Size: varies (typically 100-500MB)
- **CERT Insider Threat Dataset**: Search `"CERT insider threat dataset CMU"`
  - Carnegie Mellon University — auth, email, web, device logs with insider threat labels
  - Size: ~10GB
  - Contains: logon.csv (authentication), device.csv (USB), http.csv, email.csv

---

### 5. DNS — DOWNLOAD NEEDED (WHOIS files corrupted)

**What you have now (GENUINE):**
- `dga_data.csv` (7MB, 160K rows) — Known DGA families dataset. Balanced 80K DGA / 80K legit. Domains are real text. Subclasses: cryptolocker (37K), alexa (43K), newgoz (9K), gameoverdga (8K), nivdort (8K), necurs (8K), goz (6K), bamital (2K), legit (37K).
- `CIC-Bell-DNS-EXFil-2021/` (366MB, 60 CSV files + PCAPs) — **GENUINE**: DNS exfiltration detection dataset from Canadian Institute for Cybersecurity. Attack (heavy/light by file type) + Benign.
- `ooni_dns_normal.json` (588KB) — OONI DNS measurement data (small, supplementary)

**What was DELETED (all 4 corrupted):**
- `CSV_benign.csv` (266MB) — Domain column contained numbers (`1.8348756474779464`) instead of domain names. Column mapping completely broken.
- `CSV_malware.csv` (2.7MB) — Same corruption: Domain = `"-1.0"`, Domain_Name = `"['d'"`. Broken parsing.
- `CSV_phishing.csv` (2.8MB) — Same: Domain = `NaN` values everywhere
- `CSV_spam.csv` (2.4MB) — Same: Domain = `"defaultdict(<class 'int'>"` — Python object serialized into CSV!

**What to download:**

#### OPTION A — CIC-BCCC-TabAdv-2024 DNS Dataset (RECOMMENDED)
- **What**: Updated DNS malware/DGA dataset from Canadian Institute for Cybersecurity
- **Where**: Search Kaggle `"CIC DNS"`
- **Alternative**: Search Google `"CIC-BCCC-TabAdv-2024 dataset"`
- **Size**: ~200MB
- **Labels**: Benign, Malware, DGA, Phishing — exactly what we need

#### OPTION B — Re-download the CIC WHOIS dataset properly
- **What**: The corrupted `CSV_benign/malware/phishing/spam.csv` files came from CIC's domain reputation dataset
- **Where**: Search Kaggle `"CIC-Bell-DNS-2021"` or `"canadian institute cybersecurity DNS"`
- **Note**: The corruption was likely caused by improper download/extraction — the original dataset has proper domain names
- **Size**: ~300MB total

#### OPTION C — BAMBENEK DGA Feed + Majestic Million
- **DGA domains**: Search `"bambenek consulting DGA domains"` — real-time DGA domain feed (free)
- **Benign domains**: Search `"Majestic Million"` (majestic.com/reports/majestic-million) — top 1M legitimate domains
- **Combine**: Creates a large, fresh DGA vs legitimate domain dataset
- **Format**: Text files, one domain per line

---

### 6. CLOUD AWS — **CRITICAL GAP** (NEEDS LABELED DATA)

**What you have now:**
- `nineteenFeaturesDf.csv` (994MB, ~1.9M rows) — Real AWS CloudTrail events with 19 columns. Deep audit found IPs are mostly real (only 3% start with 255.x), full ISO timestamps. Fields: eventName, sourceIPAddress, userAgent, eventSource, awsRegion, userIdentitytype, errorCode, errorMessage, requestID. **BUT: ZERO LABELS — no attack/normal classification.**
- `stratus-detonation-logs/` (35 JSON files) — **GENUINE**: Datadog Stratus Red Team attack pattern definitions mapping API calls to MITRE ATT&CK tactics.

**What was DELETED:**
- `dec12_18features.csv` (792MB) — IPs truncated to 2 octets (`255.253`), timestamps truncated to month only (`2017-02`). Just a degraded version of nineteenFeaturesDf.csv with 1 fewer column.

**What to download:**

#### OPTION A — Self-label existing CloudTrail with Stratus patterns (QUICKEST)
- No download needed — use the 1.9M CloudTrail rows + 35 Stratus attack definitions you already have
- Match `eventName` in CloudTrail against known attack APIs from Stratus patterns
- Examples of attack APIs: `GetPasswordData`, `CreateKeyPair`, `ModifyInstanceAttribute`, `DeleteTrail`, `StopLogging`, `PutBucketPolicy`, `LeaveOrganization`
- Rule-based labeling: `errorCode = "AccessDenied" | "UnauthorizedOperation"` + high-risk eventName → attack
- **Pros**: 1.9M labeled events immediately. **Cons**: Rule-based labels may miss novel attacks.

#### OPTION B — CloudTrail Attack Dataset (RECOMMENDED for quality)
- **What**: Labeled AWS CloudTrail logs with known attacks
- **Where**: Search Kaggle `"AWS CloudTrail attack"` or `"cloud security dataset"`
- **Alternative**: Search `"Spacesiren AWS honeypot dataset"` — AWS honeypot capturing real attacker behavior
- **Size**: Varies (50-500MB typical)

#### OPTION C — Generate labeled data using Stratus Red Team tool
- **What**: Run Stratus Red Team against a test AWS account → generates labeled CloudTrail attack events
- **Where**: GitHub → search `DataDog/stratus-red-team`
- **How**: Install Go binary, configure AWS credentials, run attack techniques, capture CloudTrail output
- **What you get**: Ground truth attack events with exact technique labels
- **Pros**: Perfect labels, real API calls. **Cons**: Needs an AWS account.

#### OPTION D — CIRA-CIC-DoHBrw-2020 (DNS-over-HTTPS in cloud context)
- **Where**: Search Kaggle `"CIRA-CIC-DoHBrw-2020"`
- **What**: DNS-over-HTTPS traffic dataset — captures cloud/encrypted DNS tunneling attacks
- **Size**: ~2GB
- **Labels**: Benign DoH, Malicious DoH

---

### 7. KUBERNETES — **CRITICAL GAP** (EMPTY DIRECTORY)

**What you have now:** NOTHING — directory is completely empty after all synthetic data was deleted.

**What to download:**

#### OPTION A — Falco + Kubernetes Goat (RECOMMENDED)
- **Falco Event Generator**: GitHub → search `falcosecurity/event-generator`
  - Generates realistic K8s security events: container escape, privilege escalation, crypto mining
  - Run against any K8s cluster → captures audit log events with known labels
- **Kubernetes Goat**: GitHub → search `madhuakula/kubernetes-goat`
  - Deliberately vulnerable K8s environment
  - Deploy, run attacks, capture audit logs → ground truth labeled data
  - Scenarios: SSRF, container escape, RBAC misconfiguration, secret access
- **Size**: Tool downloads are small (~50MB), output depends on how long you run

#### OPTION B — Real K8s audit log datasets
- **Where**: Search Kaggle `"kubernetes audit log"` or `"container security dataset"`
- **Microsoft Azure K8s**: Search `"Azure Kubernetes audit logs dataset"`
- **Google GKE audit**: Search `"GKE audit log dataset"`
- **Note**: Public labeled K8s audit datasets are RARE — this is a known gap in the security research community

#### OPTION C — Generate from your own cluster
- Your CLIF pipeline already has a K8s deployment
- Enable K8s audit logging: `--audit-policy-file` in kube-apiserver
- Run normal operations for 1 hour → normal audit events
- Run kube-hunter (`pip install kube-hunter`) or kube-bench → attack audit events
- Label by time window

#### OPTION D — Syscall-level container datasets
- **Where**: Search Kaggle `"container intrusion detection"` or `"LID-DS"`
- **LID-DS (Leipzig Intrusion Detection Dataset)**: Search `"LID-DS dataset"`
  - System call sequences from containerized applications under attack
  - 13 attack scenarios: bruteforce, privilege escalation, data exfiltration, etc.
  - Size: ~5GB
- **ADFA-LD**: Search `"ADFA-LD syscall dataset"` — older but well-cited Linux syscall dataset

---

### 8. WEB SERVER — DOWNLOAD NEEDED (CSIC was preprocessed)

**What you have now (GENUINE):**
- `goodqueries.txt` (22.9MB, 1.29M lines) — Real benign HTTP request paths
- `badqueries.txt` (3.2MB, 48K lines) — Real attack HTTP queries (SQL injection, XSS, path traversal, etc.)
- `Loghub_Apache/` — Small Apache access log sample (167KB, 2K lines)

**What was DELETED:**
- `csic_database.csv` (28.2MB, 61K rows) — Re-saved version with `pd.to_csv(index=True)` artifact (`Unnamed: 0` column). Classification column was converted from original text labels ('Normal'/'Anomalous') to numeric 0/1. Not the original CSIC format.

**What to download:**

#### OPTION A — Re-download CSIC 2010 HTTP Dataset (RECOMMENDED)
- **What**: The ORIGINAL CSIC 2010 HTTP dataset with text-format requests and 'Normal'/'Anomalous' labels
- **Where**: Search Kaggle `"CSIC 2010 HTTP"`
- **Alternative**: Search Google `"CSIC 2010 HTTP dataset download"` or `"csic_database"` on Kaggle
- **What you get**: ~61K labeled HTTP requests — Normal (36K) + Anomalous (25K)
  - Attack types: SQL injection, XSS, path traversal, buffer overflow, CRLF injection, command injection
  - Format: Full HTTP request text with method, URL, headers, body
- **Size**: ~30MB
- **IMPORTANT**: Make sure the downloaded version has text labels ('Normal'/'Anomalous'), NOT numeric 0/1

#### OPTION B — Additional web attack datasets
- **PKDD 2007 Web Intrusion**: Search Kaggle `"web intrusion detection"`
- **HTTPParams Dataset**: Search `"HTTP parameter pollution dataset"`
- **FWAF Dataset**: Search Kaggle `"web application firewall dataset"`
  - Larger web attack dataset with more attack categories
  - Size: ~100-300MB

---

### 9. NETFLOW — READY (no action needed)

**What you have (GENUINE — verified against official NF-UNSW spec):**
- `NF-UNSW-NB15-v3.csv` (551MB, 2,365,424 rows, 55 columns) 
  - Labels: Normal (2.24M) vs Attack (128K)
  - 10 attack categories: Exploits (43K), Fuzzers (34K), Generic (20K), Reconnaissance (17K), DoS (6K), Backdoor (5K), Shellcode (2K), Analysis (1K), Worms (158)
  - Rich features: PROTOCOL, L4_DST_PORT, IN_BYTES, OUT_BYTES, TCP_FLAGS, FLOW_DURATION_MILLISECONDS

**No download needed — this is one of the best labeled NetFlow datasets available**

---

### 10. IDS/IPS — READY (just integrate into pipeline)

**What you have (GENUINE — exact official row counts verified):**
- `CIC-IDS2018/` (6.5GB, 10 CSV files, ~10M+ rows) — Canadian Institute for Cybersecurity
  - 80 flow features per record + Label column
  - `02-14-2018.csv`: 1.05M rows — FTP-BruteForce (193K), SSH-Bruteforce (188K)
    - `02-15-2018.csv`: 1.05M rows — DoS-GoldenEye (42K), DoS-Slowloris (11K)
    - `02-16-2018.csv`: 1.05M rows — DoS-Hulk (462K), DoS-SlowHTTPTest (140K)
    - Remaining 7 files: DDoS, Botnet, Infiltration, Web attacks, etc.
  - This data was never integrated into the v7 training pipeline!
- `KDDTrain+.txt` (18.2MB, 125,973 lines) + `KDDTest+.txt` (3.3MB, 22,544 lines) — NSL-KDD classic, exact official counts verified

**No download needed — integrate the existing CIC-IDS-2018!**

---

## DOWNLOAD CHECKLIST (POST-AUDIT)

### Must Download (6 categories need data)

| Priority | # | What | Where to Search | Expected Size |
|----------|---|------|-----------------|---------------|
| **CRITICAL** | 6 | Labeled Cloud security data | Kaggle: `"AWS CloudTrail attack"` | ~200MB |
| **CRITICAL** | 7 | Real K8s audit logs | GitHub: `falcosecurity/event-generator` | ~50MB |
| **HIGH** | 1+4 | LANL auth.txt.gz (covers BOTH Syslog & AD) | Google: `"LANL unified host and network dataset"` | ~12GB compressed |
| **HIGH** | 8 | CSIC 2010 HTTP original | Kaggle: `"CSIC 2010 HTTP"` | ~30MB |
| **MEDIUM** | 5 | DNS WHOIS data (re-download) or alternative | Kaggle: `"CIC DNS"` or `"CIC-BCCC-TabAdv-2024"` | ~200MB |
| LOW | 2 | (Optional) Extra Windows EVTX samples | GitHub: `sbousseaden/EVTX-ATTACK-SAMPLES` | ~500MB |

### Must Process (no download, just parse/transform)

| Dataset | Action | Output |
|---------|--------|--------|
| `SSH.log` (655K lines) | Parse syslog format, label by message content | Labeled syslog CSV |
| `baseline_security.evtx` + `baseline_system.evtx` (40MB) | Parse with `pip install python-evtx` | Normal Windows events CSV |
| `Security-Datasets/*.zip` (577MB, 165 files) | Extract zips, tag by MITRE tactic directory | Attack Windows events CSV |
| `UNSW-NB15_1.csv` (700K rows) | Add 49-column header row, strip UTF-8 BOM | Complete firewall CSV |
| `CIC-IDS2018/` (6.5GB, 10 files) | Add to training pipeline | IDS training data |
| `nineteenFeaturesDf.csv` (1.9M rows) | Self-label using Stratus patterns (if not downloading) | Labeled cloud CSV |

---

## FILES DELETED IN AUDIT (total ~1.4GB freed)

### Round 1 (previous session): 22 files, 330MB
- All `*_normalized.csv`, `*_stratified.csv`, `*_normal_only.csv` from every category
- All synthetic K8s data

### Round 2 (this session): 8 files + 18 normalized files, ~1.1GB
| File | Size | Reason |
|------|------|--------|
| `01_Syslog/lanl_auth_training.csv` | 60MB | Pipeline-added `label`/`category` columns. Categories (temporal_normal, entity_diverse, attack_context) NOT from LANL. |
| `04_AD/lanl_auth_ad_training.csv` | 35MB | Same pipeline-added label/category issue |
| `05_DNS/CSV_benign.csv` | 266MB | **CORRUPTED**: Domain column = numbers ("1.8348756474779464"), not domain names |
| `05_DNS/CSV_malware.csv` | 2.7MB | **CORRUPTED**: Domain = "-1.0", Domain_Name = "['d'" |
| `05_DNS/CSV_phishing.csv` | 2.8MB | **CORRUPTED**: Domain = NaN everywhere |
| `05_DNS/CSV_spam.csv` | 2.4MB | **CORRUPTED**: Domain = `"defaultdict(<class 'int'>"` (Python object in CSV!) |
| `06_Cloud_AWS/dec12_18features.csv` | 792MB | IPs truncated to 2 octets ("255.253"), timestamps to month only ("2017-02") |
| `08_Web_Server/csic_database.csv` | 28MB | Re-saved via pd.to_csv(index=True). Has `Unnamed: 0`. Labels numeric 0/1 instead of text. |
| 18x `*_normalized.csv` in CIC-Bell-DNS | ~70MB | Leftover processed files from last cleanup |

---

## CURRENT GENUINE INVENTORY (what remains)

| # | Directory | Size | Key Files | Status |
|---|-----------|------|-----------|--------|
| 01 | Syslog | 73MB | SSH.log (655K lines), Linux.log, OpenSSH_2k, redteam.txt | Need LANL auth download |
| 02 | Windows | 55MB | 2 EVTX (40MB), evtx_attack_data.csv, OTRF Security-Datasets/ (493 files) | Ready — process only |
| 03 | Firewall | 161MB | UNSW-NB15_1.csv (700K rows, 49 cols) | Ready — add headers |
| 04 | AD | 22KB | redteam.txt (749 lines) only | Need LANL auth download |
| 05 | DNS | 366MB | dga_data.csv (160K), CIC-Bell-DNS-EXFil-2021/ (60 CSVs + PCAPs), ooni_dns_normal.json | Need WHOIS re-download |
| 06 | Cloud | 995MB | nineteenFeaturesDf.csv (1.9M, unlabeled), stratus-detonation-logs/ (35 attack defs) | Need labels or labeled dataset |
| 07 | K8s | 0MB | EMPTY | Need full download |
| 08 | Web | 27MB | goodqueries.txt (1.29M), badqueries.txt (48K), Loghub_Apache/ | Need CSIC re-download |
| 09 | NetFlow | 551MB | NF-UNSW-NB15-v3.csv (2.37M rows, 55 cols, 10 attack types) | **READY** |
| 10 | IDS | 6.6GB | CIC-IDS-2018/ (10 CSVs, 6.5GB), KDDTrain+.txt, KDDTest+.txt | **READY** |
| | **TOTAL** | **~8.8GB** | | |

---

## EXPECTED FINAL DATASET SIZE (after downloads + processing)

| Log Type | Rows | Normal | Attack | Source |
|----------|------|--------|--------|--------|
| Syslog | ~1M+ | ~800K | ~200K+ | SSH.log + LANL auth (sampled) |
| Windows | ~100K+ | ~50K+ | ~50K+ | EVTX baseline (normal) + OTRF (attack) |
| Firewall | 700K | ~600K | ~100K | UNSW-NB15 (with headers) |
| AD | ~500K+ | ~480K | ~20K+ | LANL auth (AD-filtered) + OTRF AD attacks |
| DNS | ~1.18M | ~800K | ~380K | DGA + CIC-Bell exfil + WHOIS (re-downloaded) |
| Cloud | ~1.94M | ~1.5M+ | ~400K+ | CloudTrail (labeled) |
| K8s | ~50K+ | ~35K | ~15K | Falco/Kubernetes Goat + generated |
| Web | ~61K+ | ~36K | ~25K | CSIC 2010 (original) + good/bad queries |
| NetFlow | 2.37M | 2.24M | 128K | NF-UNSW-NB15 (ready) |
| IDS | ~10M+ | ~8M+ | ~2M+ | CIC-IDS-2018 (ready) |
| **TOTAL** | **~17M+** | | | |

---

## VERIFIED DOWNLOAD SOURCES (Cross-checked)

These are well-known, legitimate academic/research datasets:

1. **LANL Unified Host and Network Dataset** — Los Alamos National Laboratory
   - Search Google: `"LANL unified host and network dataset"` or `"csr.lanl.gov/data/cyber1"`
   - Search Kaggle: `"LANL cyber security"`
   - Provides: auth.txt.gz (~12GB) for Syslog + AD

2. **UNSW-NB15** — University of New South Wales (UNSW Sydney)
   - You ALREADY have this — just add headers

3. **CIC-IDS-2018** — Canadian Institute for Cybersecurity, UNB
   - You ALREADY have this — 6.5GB downloaded

4. **OTRF/Security-Datasets** (aka Mordor) — Open Threat Research Forge
   - You ALREADY have 577MB — needs extraction only

5. **CIC-Bell-DNS-EXF-2021** — Canadian Institute for Cybersecurity
   - You ALREADY have PCAPs + CSVs — need to re-download WHOIS portion
   - Search Kaggle: `"CIC Bell DNS"` or `"CIC-BCCC-TabAdv-2024"`

6. **NF-UNSW-NB15** — University of New South Wales
   - You ALREADY have this — 551MB, ready to use

7. **CSIC 2010** — Spanish Research Council
   - Search Kaggle: `"CSIC 2010 HTTP"` — need to re-download original with text labels

8. **NSL-KDD** — University of New Brunswick
   - You ALREADY have this — 148K rows, exact official counts

9. **Stratus Red Team** — Datadog
   - You ALREADY have 35 attack pattern definitions
   - Full tool: GitHub `DataDog/stratus-red-team`

10. **LogHub** — logpai project
    - You ALREADY have OpenSSH and Linux samples
    - Full collection: GitHub `logpai/loghub`

11. **Falco Event Generator** — Falco Security (for K8s)
    - GitHub: `falcosecurity/event-generator`
    - Generates realistic K8s security events with labels

12. **LID-DS** — Leipzig Intrusion Detection Dataset (for K8s/containers)
    - Search: `"LID-DS dataset"` — syscall-level container attack data
