# CLIF v8 Dataset Download & Preparation Guide

> **Goal**: Genuine, labeled datasets for all 10 log types before designing features.
> **Last updated**: Session 5 — All downloads complete. DoH, CIC-IDS-2017, Email, CREMEv2 datasets organized.

---

## SUMMARY TABLE (FINAL STATUS)

| # | Log Type | Status | Key Data | Rows |
|---|----------|--------|----------|------|
| 1 | Syslog | ✅ DONE | LANL auth (200K normal) + SSH.log (458K attacks) + **CREMEv2** (224K MITRE-labeled) | ~880K |
| 2 | Windows Event | ✅ DONE | EVTX-ATTACK-SAMPLES (278 EVTX) + OTRF (577MB) + baselines | ~5K+ EVTX |
| 3 | Firewall | ✅ READY | UNSW-NB15_1.csv (just add headers) | 700K |
| 4 | Active Directory | ✅ DONE | LANL auth stream-processed → `lanl_auth_ad.csv` | ~500K |
| 5 | DNS | ✅ DONE | DGA detection (HuggingFace) + CIC-Bell exfil + **DoH tunneling (CIRA-CIC)** | 2.9M + 1M + 1.17M |
| 6 | Cloud AWS | ✅ DONE | CloudTrail self-labeled w/ Stratus patterns → `cloudtrail_labeled.csv` | 1.94M |
| 7 | Kubernetes | ⏭️ SKIP | User decision: "lets not train the kubernetes" | — |
| 8 | Web Server | ✅ DONE | CSIC 2010 original Burp Suite XML (bad_request + good_request) | 121K lines |
| 9 | NetFlow | ✅ READY | NF-UNSW-NB15-v3.csv | 2.37M |
| 10 | IDS/IPS | ✅ READY | CIC-IDS-2018 (6.5GB) + **CIC-IDS-2017 (258MB)** + NSL-KDD | ~10M + 2.3M |
| 11 | Email | ✅ DONE | **7 phishing/spam CSVs** (CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, phishing_email, SpamAssasin) | 165K |

**Bottom line**: 10/11 categories ready. K8s skipped by user decision. Feature extraction + model retraining next.

---

## DETAILED PER-TYPE ANALYSIS

---

### 1. SYSLOG — ✅ DONE (LANL stream-processed)

**Source**: LANL Unified Host & Network Dataset (`D:\auth.txt.gz`, 7.3GB compressed, ~70GB raw)
**Processing**: `preprocess_lanl.py` — gzip streaming through ~1B rows, matched 749 redteam attacks
**Output**: `01_Syslog/lanl_auth_syslog.csv`
- Format: 10 columns (time, src_user, dst_user, src_computer, dst_computer, auth_type, logon_type, auth_orientation, status, label)
- Labels: attack (redteam-matched), suspicious (same time+user as attacks), normal (reservoir-sampled ~200K)
- Filter: Interactive/RemoteInteractive/CachedInteractive/Unlock logon types only

**Also present (genuine):**
- `SSH.log` (70MB, 655K lines) — Kaggle SSH-Loghub, real brute-force data (428K failed passwords + 29K invalid users)
- `Linux.log` (2.2MB), `OpenSSH_2k.log` (220KB), `loghub-linux/` (211KB)
- `redteam.txt` (22KB, 749 lines) — LANL ground truth

**CREMEv2 multi-source dataset (IEEE Access, DOI: 10.1109/ACCESS.2024.3348386):**
- `CREMEv2/original_label_syslog.csv` (68MB, 223,990 rows, 14 cols) — **KEY FILE: syslog with MITRE ATT&CK labels**
  - Columns: Time, HostName, Component, PID_or_IP, Content, EventId, EventTemplate, ParameterList, Timestamp, Label, Tactic, Technique, SubTechnique, Label_lifecycle
  - Normal: 82,078 | Attack: 141,912 (10 MITRE tactics, 14 techniques)
  - Tactics: Reconnaissance (40K), Impact (23K), Initial Access (18K), Priv Esc (17K), Execution (17K), Persistence (11K), C2 (9K), Defense Evasion (4K), Discovery (2K)
  - Techniques: Active Scanning, Exploit Public-Facing App, Exploitation for Client Exec, Resource Hijacking, Data Destruction, Ingress Tool Transfer, etc.
  - Components: apache-access (118K), proftpd (65K), sshd (1.2K), telnetd (7K), login (196)
  - 5 lifecycle stages (1-5) for attack progression modeling
- `CREMEv2/label_syslog.csv` (4.5MB, 22,617 rows, 98 cols) — Drain-parsed, one-hot encoded event templates (ML-ready)
- `CREMEv2/label_traffic.csv` (1.1GB, 3,121,115 rows, 61 cols) — Argus network flow records with labels
  - Normal: 2.14M | Attack: 981K | 5 lifecycle stages
- `CREMEv2/label_accounting.csv` (1.7GB, 7,754,982 rows, 48 cols) — Host accounting (CPU, memory, I/O) with labels
  - Normal: 7.52M | Attack: 231K | 5 lifecycle stages

---

### 2. WINDOWS EVENT — ✅ DONE (EVTX-ATTACK-SAMPLES downloaded + existing OTRF)

**New download (verified genuine):**
- `EVTX-ATTACK-SAMPLES/` (66MB, 278 EVTX files) — sbousseaden/EVTX-ATTACK-SAMPLES from GitHub
  - 10 MITRE ATT&CK tactic directories: credential_access, defense_evasion, discovery, execution, exfiltration, lateral_movement, persistence, privilege_escalation, collection, other
  - `evtx_data.csv` (4,633 rows, 326 columns) — pre-parsed attack events
  - All EVTX files verified: valid "ElfFile" magic bytes
  - Copied to `02_Windows_Event/EVTX-ATTACK-SAMPLES/`

**Previously existing (all genuine):**
- `baseline_security.evtx` + `baseline_system.evtx` (40MB total) — Normal Windows events
- `evtx_attack_data.csv` (4.1MB, 4,633 rows) — Parsed attack events
- `Security-Datasets/` (577MB, 493 files) — OTRF/Mordor attack simulations (credential_access, defense_evasion, lateral_movement, etc.)

**Processing needed**: Parse EVTX with `pip install python-evtx`, combine baselines (normal) + EVTX-ATTACK-SAMPLES + OTRF (attack)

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

### 4. ACTIVE DIRECTORY — ✅ DONE (LANL stream-processed)

**Source**: Same LANL auth.txt.gz as Syslog (#1)
**Processing**: `preprocess_lanl.py` — filtered to non-interactive logon types
**Output**: `04_Active_Directory/lanl_auth_ad.csv`
- Format: Same 10 columns as syslog output
- Labels: attack, suspicious, normal (reservoir-sampled ~500K)
- Filter: Network/Service/Batch/NewCredentials logon types + Kerberos/NTLM auth
- Also has `redteam.txt` (749 lines) as ground truth reference

---

### 5. DNS — ✅ DONE (HuggingFace DGA downloaded + existing CIC-Bell exfil)

**New download:**
- `dga_detection.csv` (127MB, 2,918,496 rows) — HuggingFace `harpomaxx/dga-detection`
  - Columns: domain, label, date, id
  - 53 DGA families: banjori (439K), post (220K), tinba (194K), cryptolocker (113K), ramdo (102K), conficker (100K), etc.
  - 1M legitimate Alexa domains
  - Source: `argencon.csv.gz` (34.1MB compressed)

**Previously existing (genuine):**
- `dga_data.csv` (7MB, 160K rows) — Known DGA families (cryptolocker, gameoverdga, nivdort, etc.)
- `CIC-Bell-DNS-EXFil-2021/` (366MB, 60 CSVs + PCAPs) — DNS exfiltration detection
- `ooni_dns_normal.json` (588KB) — Supplementary normal DNS data

**New download (DoH tunneling detection):**
- `CIRA-CIC-DoHBrw-2020/` (606MB, 5 CSVs, 1,167,269 rows) — DNS-over-HTTPS traffic classification
  - `benign-chrome.csv` (254MB, 454K rows) + `benign-firefox.csv` (206MB, 464K rows) — Normal DoH browsing
  - `mal-dns2tcp.csv` (98MB, 168K rows) + `mal-dnscat2.csv` (21MB, 37K rows) + `mal-iodine.csv` (28MB, 44K rows) — Malicious DoH tunneling
  - 35 flow features: SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp, Duration, FlowBytesSent/Received, PacketLengthVariance, etc.
  - Label column: `DoH` (1=DoH, 0=Non-DoH) — binary classification
  - Copied to `05_DNS/CIRA-CIC-DoHBrw-2020/`

**Deleted previously**: 4 corrupted WHOIS CSVs (273MB) with serialized Python objects in domain fields

---

### 6. CLOUD AWS — ✅ DONE (Self-labeled with Stratus patterns)

**Processing**: `label_cloudtrail.py` — matched eventNames against 35 Stratus Red Team attack definitions
**Output**: `06_Cloud_AWS/cloudtrail_labeled.csv` (1,033MB, 1,939,207 rows)
- Columns: original 19 + label + attack_tactic
- Labels:
  - `attack` (281 events, 0.01%) — ALWAYS-SUSPICIOUS eventNames: DeleteTrail, StopLogging, CreateAccessKey, GetPasswordData, BatchGetSecretValue, etc.
  - `suspicious` (1,439,430, 74%) — AMBIGUOUS eventNames that appear in attack chains but are also common: AssumeRole, DescribeInstances, CreateUser, etc.
  - `normal` (499,496, 26%) — eventNames never seen in attack patterns
- Attack tactic breakdown: persistence (83), initial-access (81), exfiltration (70), credential-access (41), privilege-escalation (3), defense-evasion (3)

**Source data**: `nineteenFeaturesDf.csv` (1.9M real CloudTrail rows) + `stratus-detonation-logs/` (35 JSON attack pattern files from Datadog Stratus Red Team)

---

### 7. KUBERNETES — ⏭️ SKIPPED (user decision)

**Decision**: "lets not train the kubernetes" — K8s audit log detection will not be included in v8 model training.
**Directory**: Empty (all synthetic data was deleted in Round 1).

---

### 8. WEB SERVER — ✅ DONE (CSIC 2010 original downloaded)

**New download (verified genuine):**
- `csic_bad_request.log` (88.8MB, 113,914 lines) — Original CSIC 2010 HTTP attack requests in Burp Suite XML format
  - Attack types found: SQL injection (682+), CRLF injection (104+), path traversal, XSS, buffer overflow
- `csic_good_request.log` (5.8MB, 7,738 lines) — Normal HTTP requests in Burp Suite XML format
- Downloaded from `D:\08_WEB_SERVER\Log_Files\`, copied to `08_Web_Server/`
- Format: Burp Suite XML — will need parsing to extract method, URL, headers, body

**Previously existing (genuine):**
- `goodqueries.txt` (22.9MB, 1.29M lines) — Benign HTTP request paths
- `badqueries.txt` (3.2MB, 48K lines) — Attack HTTP queries
- `Loghub_Apache/` (167KB) — Small Apache access log sample

**Processing needed**: Parse Burp XML format → extract HTTP fields → combine with existing query files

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

### 11. EMAIL — ✅ DONE (Phishing/Spam collection downloaded)

**New download (verified genuine):**
- `11_Email/` (249MB, 7 CSV files, 164,972 total rows) — Multi-source phishing/spam collection
  - `phishing_email.csv` (102MB, ~82K rows) — Largest file, mixed phishing emails
  - `CEAS_08.csv` (65MB, ~39K rows) — CEAS 2008 spam/ham dataset
  - `Enron.csv` (43MB, ~30K rows) — Enron corpus (normal emails)
  - `SpamAssasin.csv` (14MB, ~6K rows) — SpamAssassin public corpus
  - `Ling.csv` (9MB, ~3K rows) — Ling spam dataset
  - `Nigerian_Fraud.csv` (9MB, ~3.3K rows) — Nigerian 419 fraud emails
  - `Nazario.csv` (7MB, ~1.6K rows) — Nazario phishing corpus
- Columns: sender, receiver, date, subject, body, label (1=phishing/spam, 0=legitimate)
- Distribution: ~88K phishing/spam + ~80K legitimate
- Copied from `D:\email\` to `11_Email/`

**Processing needed**: Text feature extraction (subject length, link count, sender reputation, body TF-IDF, urgency keywords)

**New addition (CIC-IDS-2017):**
- `CIC-IDS-2017/` (258MB, 8 Parquet files, 2,313,810 rows) — CIC Intrusion Detection evaluation dataset
  - `Benign-Monday-no-metadata.parquet` (54MB, ~440K rows) — Normal traffic baseline
  - `DDoS-Friday-no-metadata.parquet` (24MB) — DDoS attacks (128K rows)
  - `DoS-Wednesday-no-metadata.parquet` (65MB) — DoS GoldenEye/Slowloris/Hulk (193K rows)
  - `Bruteforce-Tuesday-no-metadata.parquet` (44MB) — FTP/SSH brute force (9K rows)
  - `Botnet-Friday-no-metadata.parquet` (19MB) — Botnet traffic (1.4K rows)
  - `Portscan-Friday-no-metadata.parquet` (13MB) — Port scanning (2K rows)
  - `WebAttacks-Thursday-no-metadata.parquet` (17MB) — XSS/SQL injection/brute force (2.1K rows)
  - `Infiltration-Thursday-no-metadata.parquet` (22MB) — Infiltration (36 rows) + Heartbleed (11 rows)
  - 78 flow features + Label column
  - Copied to `10_IDS_IPS/CIC-IDS-2017/`

---

## PROCESSING CHECKLIST (remaining tasks)

| Dataset | Action | Output |
|---------|--------|--------|
| `UNSW-NB15_1.csv` (700K rows) | Add 49-column header row, strip UTF-8 BOM | Complete firewall CSV |
| `baseline_security.evtx` + `baseline_system.evtx` (40MB) | Parse with `pip install python-evtx` | Normal Windows events CSV |
| `Security-Datasets/*.zip` (577MB) | Extract zips, tag by MITRE tactic | Attack Windows events CSV |
| `EVTX-ATTACK-SAMPLES/` (278 EVTX) | Parse EVTX files + use evtx_data.csv | More attack samples |
| `csic_bad/good_request.log` | Parse Burp Suite XML format | HTTP request CSV |
| `CIC-IDS2018/` (6.5GB, 10 files) | Add to training pipeline | IDS training data |
| `CIC-IDS-2017/` (258MB, 8 Parquet) | Read with pandas, merge with CIC-2018 | Supplemental IDS data |
| `CIRA-CIC-DoHBrw-2020/` (606MB, 5 CSVs) | Feature normalize, merge with DNS training | DoH tunneling detection data |
| `11_Email/` (249MB, 7 CSVs) | Text feature extraction (subject, body, links) | Email phishing detection data |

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

## CURRENT INVENTORY

| # | Directory | Size | Key Files | Status |
|---|-----------|------|-----------|--------|
| 01 | Syslog | ~2.9GB | `lanl_auth_syslog.csv` (15MB, 200K), SSH.log (70MB, 655K), **CREMEv2/** (2.8GB, 4 files, 11.1M rows) | ✅ Ready |
| 02 | Windows | ~700MB | EVTX-ATTACK-SAMPLES/ (278 EVTX), baselines, OTRF Security-Datasets/ | ✅ Ready |
| 03 | Firewall | 161MB | `UNSW-NB15_1.csv` (700K rows, needs header) | ✅ Ready |
| 04 | Active Dir | 37MB | `lanl_auth_ad.csv` (504K rows, 702 attacks), redteam.txt | ✅ Ready |
| 05 | DNS | ~1.1GB | `dga_detection.csv` (2.9M rows), CIC-Bell-DNS-EXFil/ (366MB), **CIRA-CIC-DoHBrw-2020/** (606MB, 1.17M rows) | ✅ Ready |
| 06 | Cloud AWS | ~2GB | `cloudtrail_labeled.csv` (1.9M rows), stratus-detonation-logs/ | ✅ Ready |
| 07 | Kubernetes | — | Skipped | ⏭️ Skip |
| 08 | Web Server | 121MB | csic_bad/good_request.log, goodqueries.txt, badqueries.txt | ✅ Ready |
| 09 | NetFlow | 551MB | `NF-UNSW-NB15-v3.csv` (2.37M rows) | ✅ Ready |
| 10 | IDS/IPS | ~6.8GB | CIC-IDS-2018/ (6.5GB, 10 CSVs), **CIC-IDS-2017/** (258MB, 8 Parquet, 2.3M rows), NSL-KDD | ✅ Ready |
| 11 | Email | 249MB | **7 phishing/spam CSVs** (165K rows: CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, phishing_email, SpamAssasin) | ✅ Ready |

**Total organized data**: ~11.8 GB across 11 categories (10 active + K8s skipped)
| 03 | Firewall | 161MB | UNSW-NB15_1.csv (700K rows) | ✅ Ready (add headers) |
| 04 | AD | ~50MB+ | `lanl_auth_ad.csv` (NEW), redteam.txt | ✅ Ready |
| 05 | DNS | ~500MB | `dga_detection.csv` (2.9M rows, NEW), dga_data.csv, CIC-Bell-DNS/ | ✅ Ready |
| 06 | Cloud | ~2GB | `cloudtrail_labeled.csv` (1.9M rows, NEW), Stratus patterns | ✅ Ready |
| 07 | K8s | 0MB | EMPTY | ⏭️ Skipped |
| 08 | Web | ~120MB | `csic_bad/good_request.log` (NEW), goodqueries.txt, badqueries.txt | ✅ Ready |
| 09 | NetFlow | 551MB | NF-UNSW-NB15-v3.csv (2.37M rows) | ✅ Ready |
| 10 | IDS | 6.6GB | CIC-IDS-2018/ (10 CSVs), KDDTrain+.txt, KDDTest+.txt | ✅ Ready |
| | **TOTAL** | **~10.7GB** | | **9/10 ready** |

---

## EXPECTED TRAINING SIZES (after processing)

| Log Type | Rows | Normal | Attack/Suspicious | Primary Source |
|----------|------|--------|-------------------|----------------|
| Syslog | ~200K+ | ~200K | redteam-matched | LANL auth.txt.gz (streamed) |
| Windows | ~5K+ EVTX | baselines | 278 attack EVTX + OTRF | EVTX-ATTACK-SAMPLES + OTRF |
| Firewall | 700K | ~600K | ~100K | UNSW-NB15 |
| AD | ~500K+ | ~500K | redteam-matched | LANL auth.txt.gz (streamed) |
| DNS | 2.9M + 1M | 1M Alexa | 1.9M DGA (53 families) | harpomaxx/dga-detection + CIC-Bell |
| Cloud | 1.94M | 500K | 281 attack + 1.4M suspicious | CloudTrail + Stratus patterns |
| K8s | — | — | — | SKIPPED |
| Web | 121K lines | 7.7K good | 113K bad | CSIC 2010 Burp XML |
| NetFlow | 2.37M | 2.24M | 128K | NF-UNSW-NB15-v3 |
| IDS | ~10M+ | majority | 7 attack types | CIC-IDS-2018 + NSL-KDD |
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
