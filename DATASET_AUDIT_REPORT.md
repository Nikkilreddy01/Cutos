# DATASET AUDIT REPORT — Feature Extraction & Training Readiness

**Date:** June 2025 (v2 — post-cleanup, post-CREMEv2)
**Location:** `C:\CLIF\agents\Data\Latest_Dataset\`
**Total Size:** ~14.6 GB across 11 categories
**Active Categories:** 10 of 11 (07_Kubernetes empty)
**Total Labeled Rows:** ~37M+

---

## TABLE OF CONTENTS

1. [Executive Summary](#executive-summary)
2. [Current v7 Feature Vector (32 features)](#current-v7-feature-vector)
3. [Per-Category Audit & Feature Extraction](#per-category-audit)
4. [Data Quality Issues & Fixes](#data-quality-issues)
5. [Unified Feature Extraction Plan](#unified-feature-extraction-plan)
6. [Cross-Dataset Feature Alignment](#cross-dataset-feature-alignment)
7. [Preprocessing Pipeline Steps](#preprocessing-pipeline)
8. [Training Readiness Matrix](#training-readiness-matrix)

---

## 1. EXECUTIVE SUMMARY

| Status | Count | Details |
|--------|-------|---------|
| ✅ READY | 10/11 | Sufficient data, labels present, benign + attack |
| ❌ EMPTY | 1/11 | 07_Kubernetes — needs synthetic generation |
| ⚠️ DATA QUALITY | 3 datasets | NetFlow Inf values, CIC-IDS NaN, Firewall BOM/no-header |

### Key Findings
- **3 critical bugs found in v7 model**: AE Sigmoid vs z-scored inputs; 6 features always zero; top 4 features trained on synthetic text
- **Current 32-feature vector needs redesign**: Track C (text features) trained on synthetic data; Track D (behavioral) has circular dependencies
- **New datasets added**: CREMEv2 (142K MITRE-labeled syslog attacks), DoH (1.2M flows), CIC-IDS-2017 (2.3M), Email (165K)
- **Total available data**: ~37M+ labeled rows across all categories — more than sufficient for any architecture

---

## 2. CURRENT v7 FEATURE VECTOR

The triage agent (`agents/triage/feature_extractor.py`) uses a 32-feature vector organized into 4 tracks:

| Track | Name | Features | Status |
|-------|------|----------|--------|
| A | Universal | 12 (hour_of_day, day_of_week, is_off_hours, severity_numeric, event_id_risk_score, action_type, is_admin_action, has_known_ioc, entity_event_rate, entity_error_rate, entity_unique_actions, source_novelty) | ⚠️ entity_* features use EWMA at inference, zero at training |
| B | Network | 8 (dst_port, protocol_numeric, byte_ratio, total_bytes_log, conn_rate_fast, conn_rate_slow, rate_acceleration, port_entropy) | ⚠️ Only for network events; 0 for auth/syslog |
| C | Text | 6 (message_entropy, message_length_log, numeric_ratio, special_char_ratio, keyword_threat_score, template_novelty) | ❌ Trained on synthetic text — MUST retrain on real data |
| D | Behavioral | 6 (host_score_baseline_z, user_score_baseline_z, kill_chain_stage, kill_chain_velocity, cross_host_correlation, dns_query_entropy) | ❌ Computed externally, masked for AE — causes train/infer divergence |

**Recommendation:** Keep Track A and B concepts but retrain from scratch on real dataset features. Replace Track C text features with dataset-specific engineered features. Redesign Track D to avoid circular dependencies.

---

## 3. PER-CATEGORY AUDIT & FEATURE EXTRACTION

---

### 01_Syslog/ (2.8 GB, 16 files)

#### Files Present:
| File | Size | Rows | Columns |
|------|------|------|---------|
| lanl_auth_syslog.csv | 15.3 MB | 200,023 | 10 |
| SSH.log | 70.0 MB | 655,147 | raw syslog |
| CREMEv2/original_label_syslog.csv | 67.6 MB | 223,990 | 14 |
| CREMEv2/label_traffic.csv | 1,075 MB | 3,121,115 | 61 |
| CREMEv2/label_accounting.csv | 1,660 MB | 7,754,982 | 48 |
| CREMEv2/label_syslog.csv | 4.5 MB | 22,488 | 14 (Drain-parsed) |
| Linux.log | 2.2 MB | ~10K | raw |
| OpenSSH_2k.log + structured | 0.5 MB | 2,000 | 6 (structured) |
| loghub-linux/ | 0.5 MB | 2,000 | 6 (structured) |

#### Column Detail — lanl_auth_syslog.csv:
```
time, src_user, dst_user, src_computer, dst_computer, auth_type, logon_type, auth_orientation, status, label
```
- auth_type: {?: 73K, Negotiate: 126K, MS_AUTH_V1: 64, Wave: 5}
- logon_type: {Unlock: 127K, Interactive: 65K, RemoteInteractive: 5K, CachedInteractive: 3K}
- status: {Success: 187K, Fail: 13K}
- label: {normal: 200K, suspicious: 23} — **0 attacks (all lateral movement went to AD)**

#### Column Detail — CREMEv2/original_label_syslog.csv:
```
Time, HostName, Component, PID_or_IP, Content, EventId, EventTemplate, ParameterList,
Timestamp, Label, Tactic, Technique, SubTechnique, Label_lifecycle
```
- Labels: Normal: 82K, Attack: 142K
- 10 MITRE Tactics, 14 Techniques
- Components: apache-access: 118K, proftpd: 65K, sshd: 1.2K, telnetd: 7K
- Lifecycle stages: 0-5 (attack progression)

#### Column Detail — SSH.log (raw):
```
Raw syslog format: "Jun 15 15:14:22 combo sshd[1234]: Failed password for root from 10.0.0.1 port 12345 ssh2"
```
- Failed_root: 177K, auth_failure: 231K, Failed_invalid_user: 20K, Invalid_user: 15K
- Accepted: 182, Connection_closed: 69K

#### Extractable Features for Syslog:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| hour_of_day | time/Time/Timestamp | int | Extract hour from timestamp |
| day_of_week | time/Time/Timestamp | int | Extract day from timestamp |
| is_off_hours | time | binary | Weekend + 22:00-06:00 |
| auth_type_encoded | auth_type | int | Label encode: Negotiate=0, ?=1, etc. |
| logon_type_encoded | logon_type | int | Label encode: Interactive=0, Unlock=1, etc. |
| auth_orientation_encoded | auth_orientation | int | LogOn=0, LogOff=1, TGS=2, TGT=3, AuthMap=4 |
| status_is_fail | status | binary | Fail=1, Success=0 |
| src_dst_user_match | src_user == dst_user | binary | Self-authentication flag |
| src_dst_computer_match | src_computer == dst_computer | binary | Local vs remote auth |
| fail_rate_per_src | aggregated | float | Rolling failure rate per source |
| unique_dst_per_src | aggregated | int | Count distinct destinations per source |
| component_encoded | Component (CREMEv2) | int | sshd=0, telnetd=1, proftpd=2, apache=3 |
| event_template_id | EventId (CREMEv2) | int | Drain3 template cluster ID |
| message_entropy | Content/raw | float | Shannon entropy of log message |
| message_length | Content/raw | int | Log message character count |
| tactic_encoded | Tactic (CREMEv2 only) | int | MITRE tactic ID for supervised labels |
| lifecycle_stage | Label_lifecycle | int | 0-5 attack progression stage |

---

### 02_Windows_Event/ (687 MB, 840 files)

#### Files Present:
| File | Size | Content |
|------|------|---------|
| evtx_attack_data.csv | 4.1 MB | 4,633 parsed attack events, 326 cols |
| baseline_security.evtx | 20.1 MB | Benign Windows Security events (needs parsing) |
| baseline_system.evtx | 20.1 MB | Benign Windows System events (needs parsing) |
| EVTX-ATTACK-SAMPLES/ | 66.3 MB | 278 raw .evtx files organized by MITRE tactic |
| Security-Datasets/ | 576.6 MB | OTRF/Mordor datasets (zip/tar.gz + JSON) |

#### Column Detail — evtx_attack_data.csv (326 columns, key ones):
```
EventID, Channel, Computer, EVTX_Tactic, SystemTime, ProcessName, IpAddress,
SubjectUserName, TargetUserName, LogonType, ServiceName, CommandLine, ParentProcessName,
TargetFilename, SourceAddress, DestinationHostname, DestinationPort, ...
```
- ALL 4,633 rows are attack data — no benign
- Top EventIDs: 5145 (950, SMB share access), 1 (843, process creation), 7 (613, image loaded), 11 (185, file created), 4624 (69, logon)
- Tactics: Lateral Movement: 1,288 | Privilege Escalation: 1,088 | Execution: 533 | C2: 432 | Defense Evasion: 431 | Persistence: 411 | Credential Access: 283 | Discovery: 167
- Channels: Sysmon: 2,401 | Security: 1,496 | Application: 393

#### Extractable Features for Windows Events:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| event_id_numeric | EventID | int | Direct: 4624, 4625, 1, 7, etc. |
| event_id_risk_score | EventID | float | Lookup table: 4688/1=high, 4624=medium, etc. |
| channel_encoded | Channel | int | Security=0, Sysmon=1, Application=2, System=3 |
| logon_type_encoded | LogonType | int | Interactive=2, Network=3, Service=5, etc. |
| has_command_line | CommandLine not empty | binary | Process execution indicator |
| command_line_length | len(CommandLine) | int | Long commands = suspicious |
| command_line_entropy | Shannon(CommandLine) | float | Encoded/obfuscated commands |
| has_parent_process | ParentProcessName | binary | Orphan process detection |
| is_suspicious_parent | ParentProcessName | binary | cmd→powershell, winword→cmd, etc. |
| has_network_connection | IpAddress/DestinationPort | binary | Lateral movement indicator |
| dst_port | DestinationPort | int | Direct port number |
| is_admin_logon | TargetUserName | binary | Admin/SYSTEM/Administrator accounts |
| process_name_risk | ProcessName | float | Lookup: powershell/cmd/wmic=high |
| hour_of_day | SystemTime | int | Temporal feature |
| tactic_encoded | EVTX_Tactic | int | MITRE tactic label (for supervised) |

**Preprocessing Required:**
1. Parse `baseline_security.evtx` + `baseline_system.evtx` for benign baseline (40.2 MB EVTX → need python-evtx library)
2. 278 raw EVTX attack files need parsing for additional training data
3. Security-Datasets compressed archives need extraction and JSON parsing

---

### 03_Firewall/ (161 MB, 1 file)

#### Files Present:
| File | Size | Rows | Columns |
|------|------|------|---------|
| UNSW-NB15_1.csv | 161.2 MB | 700,001 | 49 (NO HEADER) |

#### Column Detail (49 columns, standard UNSW-NB15 header):
```
srcip, sport, dstip, dsport, proto, state, dur, sbytes, dbytes, sttl, dttl, sloss, dloss,
service, sload, dload, spkts, dpkts, swin, dwin, stcpb, dtcpb, smeansz, dmeansz,
trans_depth, res_bdy_len, sjit, djit, stime, ltime, sintpkt, dintpkt, tcprtt, synack,
ackdat, is_sm_ips_ports, ct_state_ttl, ct_flw_http_mthd, is_ftp_login, ct_ftp_cmd,
ct_srv_src, ct_srv_dst, ct_dst_ltm, ct_src_ltm, ct_src_dport_ltm, ct_dst_sport_ltm,
ct_dst_src_ltm, attack_cat, label
```

**Label Distribution:**
- Normal: 677,786 (96.8%) | Generic: 7,520 | Exploits: 5,434 | Fuzzers: 5,036
- Reconnaissance: 1,822 | DoS: 1,226 | Backdoors: 534 | Analysis: 526 | Shellcode: 223 | Worms: 24

**Data Quality Issues:**
- ⚠️ **NO HEADER ROW** — must prepend the 49-column header
- ⚠️ **UTF-8 BOM** on first field: `ï»¿59.166.0.0` → strip BOM before parsing
- ✅ Only `attack_cat` has empties (677K = benign rows, expected)

#### Extractable Features for Firewall:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| dst_port | dsport | int | Direct |
| src_port | sport | int | Direct |
| protocol_encoded | proto | int | tcp=6, udp=17, icmp=1 |
| state_encoded | state | int | FIN=0, CON=1, INT=2, etc. |
| service_encoded | service | int | dns=0, http=1, ftp=2, smtp=3, -=4 |
| duration | dur | float | Connection duration in seconds |
| src_bytes | sbytes | int | Bytes sent |
| dst_bytes | dbytes | int | Bytes received |
| byte_ratio | sbytes/(sbytes+dbytes) | float | Upload vs download ratio |
| total_bytes_log | log10(1+sbytes+dbytes) | float | Log-scaled total |
| src_ttl | sttl | int | Source time-to-live |
| dst_ttl | dttl | int | Destination time-to-live |
| ttl_diff | abs(sttl-dttl) | int | TTL anomaly detection |
| src_loss | sloss | int | Source packet loss |
| dst_loss | dloss | int | Destination packet loss |
| src_load | sload | float | Source bits/sec |
| dst_load | dload | float | Destination bits/sec |
| src_packets | spkts | int | Source packet count |
| dst_packets | dpkts | int | Destination packet count |
| packet_ratio | spkts/(spkts+dpkts) | float | Packet direction ratio |
| tcp_rtt | tcprtt | float | Round-trip time |
| syn_ack_time | synack | float | SYN-ACK delay |
| ack_time | ackdat | float | ACK delay |
| jitter_src | sjit | float | Source jitter |
| jitter_dst | djit | float | Destination jitter |
| is_same_ips_ports | is_sm_ips_ports | binary | Src==Dst check |
| ct_state_ttl | ct_state_ttl | int | Connection count by state+TTL |
| ct_srv_src | ct_srv_src | int | Service connections from source |
| ct_srv_dst | ct_srv_dst | int | Service connections to destination |
| trans_depth | trans_depth | int | HTTP transaction depth |
| res_body_len | res_bdy_len | int | HTTP response body length |
| attack_category | attack_cat | int | Label for supervised training |

---

### 04_Active_Directory/ (37.4 MB, 2 files)

#### Files Present:
| File | Size | Rows | Columns |
|------|------|------|---------|
| lanl_auth_ad.csv | 37.4 MB | 504,119 | 10 |
| redteam.txt | 0.02 MB | 749 | 4 (timestamp, src_user, src_comp, dst_comp) |

#### Column Detail — lanl_auth_ad.csv:
```
time, src_user, dst_user, src_computer, dst_computer, auth_type, logon_type,
auth_orientation, status, label
```
- auth_type: {?: 280K, Kerberos: 175K, NTLM: 25K, Negotiate: 24K}
- logon_type: {Network: 409K, ?: 71K, Service: 23K, Batch: 852, NewCredentials: 514, NetworkCleartext: 199}
- auth_orientation: {LogOn: 224K, LogOff: 209K, TGS: 47K, TGT: 18K, AuthMap: 5K}
- status: {Success: 498K, Fail: 6K}
- label: {normal: 500K, suspicious: 3,417, attack: 702}

#### Extractable Features for AD:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| hour_of_day | time | int | Extract from epoch seconds |
| auth_type_encoded | auth_type | int | Kerberos=0, NTLM=1, Negotiate=2, ?=3 |
| logon_type_encoded | logon_type | int | Network=0, Service=1, Batch=2, etc. |
| auth_orientation_encoded | auth_orientation | int | LogOn=0, LogOff=1, TGS=2, TGT=3, AuthMap=4 |
| status_is_fail | status | binary | Fail=1, Success=0 |
| is_kerberos | auth_type | binary | Kerberos-specific flag |
| is_network_logon | logon_type | binary | Network logon (lateral movement indicator) |
| src_dst_user_match | src_user == dst_user | binary | Self-auth detection |
| src_dst_computer_match | src_computer == dst_computer | binary | Local vs remote |
| tgt_tgs_ratio | aggregated | float | TGT/TGS ratio per user (ticket abuse) |
| fail_rate_per_user | aggregated | float | Rolling auth failure rate |
| unique_dst_computers | aggregated | int | Distinct targets per source |
| unique_src_per_dst | aggregated | int | Distinct sources per target (spray detection) |
| logon_logoff_ratio | aggregated | float | LogOn/LogOff balance per entity |
| auth_type_entropy | aggregated | float | Shannon entropy of auth types per user |
| time_since_last_event | time diff | float | Inter-event time per entity |

---

### 05_DNS/ (1.1 GB, 71 files)

#### Sub-datasets:

**A. dga_detection.csv (127 MB, 2,918,497 rows, 4 cols)**
```
domain, label, date, id
```
- Labels: normal.alexa: 1M | 53 DGA families (banjori: 439K, post: 220K, tinba: 194K, cryptolocker: 113K, ramdo: 102K, conficker: 100K, matsnu: 100K, pushdo: 94K, ramnit: 92K, etc.)
- Note: `dga_data.csv` (7 MB, 160K rows) is a smaller version with 7 families; `argencon.csv.gz` (33 MB) is the same as dga_detection.csv compressed → **Use dga_detection.csv only**

**B. CIRA-CIC-DoHBrw-2020/ (606 MB, 5 files, 1,167,269 total rows, 35 cols)**
```
SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp, Duration,
FlowBytesSent, FlowSentRate, FlowBytesReceived, FlowReceivedRate,
PacketLengthVariance, PacketLengthStandardDeviation, PacketLengthMean,
PacketLengthMedian, PacketLengthMode, PacketLengthSkewFromMedian,
PacketLengthSkewFromMode, PacketLengthCoefficientofVariation,
PacketTimeVariance, PacketTimeStandardDeviation, PacketTimeMean,
PacketTimeMedian, PacketTimeMode, PacketTimeSkewFromMedian,
PacketTimeSkewFromMode, PacketTimeCoefficientofVariation,
ResponseTimeTimeVariance, ResponseTimeTimeStandardDeviation, ResponseTimeTimeMean,
ResponseTimeTimeMedian, ResponseTimeTimeMode, ResponseTimeTimeSkewFromMedian,
ResponseTimeTimeSkewFromMode, ResponseTimeTimeCoefficientofVariation, DoH
```
- benign-chrome: 545K | benign-firefox: 372K | mal-dns2tcp: 168K | mal-dnscat2: 36K | mal-iodine: 47K
- Label: `DoH` column (True/False)

**C. CIC-Bell-DNS-EXFil-2021/ (358 MB, 60 files)**
- Stateful features (27 cols): `rr, A_frequency, NS_frequency, CNAME_frequency, SOA_frequency, NULL_frequency, PTR_frequency, HINFO_frequency, MX_frequency, TXT_frequency, AAAA_frequency, SRV_frequency, OPT_frequency, rr_type, rr_count, rr_name_entropy, rr_name_length, distinct_ns, distinct_ip, unique_country, unique_asn, distinct_domains, reverse_dns, a_records, unique_ttl, ttl_mean, ttl_variance`
- Stateless features (15 cols): `timestamp, FQDN_count, subdomain_length, upper, lower, numeric, entropy, special, labels, labels_max, labels_average, longest_word, sld, len, subdomain`
- Attack types: audio/compressed/exe/image/text/video exfiltration (light + heavy)

**D. ooni_dns_normal.json (0.6 MB, 2,000 records)**
```
measurement_id, test_name, input, probe_asn, probe_cc, resolver_ip, anomaly, confirmed, failure, test_runtime
```

#### Extractable Features for DNS:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| domain_length | domain | int | len(domain) |
| domain_entropy | domain | float | Shannon entropy of characters |
| subdomain_depth | domain | int | Count of '.' separators |
| has_digits | domain | binary | Contains numeric characters |
| digit_ratio | domain | float | Proportion of digits |
| consonant_ratio | domain | float | Consonants / total alpha |
| max_consonant_run | domain | int | Longest consecutive consonant sequence |
| bigram_frequency | domain | float | Average bigram frequency vs English |
| is_hex_like | domain | binary | Domain looks like hex string |
| tld_risk_score | domain | float | TLD risk lookup (.xyz, .top = high) |
| unique_chars | domain | int | Count of distinct characters |
| dga_family | label | int | DGA family label encoding |
| flow_duration | Duration (DoH) | float | DNS-over-HTTPS flow duration |
| flow_bytes_sent | FlowBytesSent | int | Bytes sent in DoH tunnel |
| flow_bytes_received | FlowBytesReceived | int | Bytes received |
| pkt_length_variance | PacketLengthVariance | float | Packet size variation |
| pkt_length_mean | PacketLengthMean | float | Mean packet size |
| pkt_time_variance | PacketTimeVariance | float | Inter-packet time variation |
| response_time_mean | ResponseTimeTimeMean | float | DNS response latency |
| rr_type_frequencies | A/NS/CNAME/TXT/NULL freq | float[] | Record type distribution |
| rr_name_entropy | rr_name_entropy | float | Resource record name entropy |
| ttl_mean | ttl_mean | float | Average TTL |
| ttl_variance | ttl_variance | float | TTL variation |
| distinct_domains | distinct_domains | int | Unique domains in query set |

---

### 06_Cloud_AWS/ (2.0 GB, 37 files)

#### Files Present:
| File | Size | Rows | Columns |
|------|------|------|---------|
| cloudtrail_labeled.csv | 1,033 MB | 1,939,207 | 21 |
| nineteenFeaturesDf.csv | 994 MB | 1,939,206 | 19 |
| stratus-detonation-logs/ | 0.5 MB | 310 records | 35 JSON files |

**Note:** `nineteenFeaturesDf.csv` is a SUBSET of `cloudtrail_labeled.csv` (same data minus `label` and `attack_tactic` columns). **Use `cloudtrail_labeled.csv` only.**

#### Column Detail — cloudtrail_labeled.csv (21 cols):
```
eventID, eventTime, sourceIPAddress, userAgent, eventName, eventSource, awsRegion,
eventVersion, userIdentitytype, eventType, requestID, userIdentityaccountId,
userIdentityprincipalId, userIdentityarn, userIdentityaccessKeyId, userIdentityuserName,
errorCode, errorMessage, requestParametersinstanceType, label, attack_tactic
```
- Labels: normal: 499K | suspicious: 1,440K | attack: 281
- Top events: RunInstances: 1.3M, DescribeSnapshots: 103K, AssumeRole: 79K
- attack_tactic: credential-access, defense-evasion, discovery, execution, exfiltration, impact, initial-access, lateral-movement, persistence, privilege-escalation

#### Column Detail — Stratus Red Team (310 events, 35 JSON files):
- 10 MITRE tactics covered (credential-access: 5 techniques, defense-evasion: 6, persistence: 8, etc.)
- Fields per event: awsRegion, errorCode, eventCategory, eventID, eventName, eventSource, eventTime, eventType, requestParameters, etc.

**Data Quality Issues:**
- ⚠️ NaN: requestParametersinstanceType (31.8%), errorMessage (22.7%), errorCode (22.3%), userIdentityuserName (5.7%)
- These are expected sparsity — not all API calls have error codes or instance types

#### Extractable Features for CloudTrail:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| hour_of_day | eventTime | int | Extract hour from ISO timestamp |
| day_of_week | eventTime | int | Day of week |
| event_name_encoded | eventName | int | Label encode top-50 events |
| event_source_encoded | eventSource | int | ec2=0, iam=1, s3=2, etc. |
| identity_type_encoded | userIdentitytype | int | Root=0, IAMUser=1, AssumedRole=2 |
| is_root | userIdentitytype | binary | Root account usage |
| has_error | errorCode not empty | binary | API call failed |
| error_code_encoded | errorCode | int | AccessDenied=0, etc. |
| region_encoded | awsRegion | int | Common vs unusual regions |
| is_read_only | eventName starts with Describe/Get/List | binary | Read vs write action |
| is_sensitive_service | eventSource | binary | iam/sts/secretsmanager/kms = true |
| user_agent_risk | userAgent | float | Console vs SDK vs unusual scripts |
| unique_events_per_user | aggregated | int | Distinct API calls per identity |
| unique_regions_per_user | aggregated | int | Region diversity per identity |
| error_rate_per_user | aggregated | float | API error rate per identity |
| has_instance_type | requestParametersinstanceType | binary | EC2 action indicator |
| source_ip_entropy | sourceIPAddress | float | IP diversity per session |

---

### 07_Kubernetes/ — ❌ EMPTY

No data. Low priority — defer to Sprint 3-4. Synthetic generation needed covering:
- Normal: pod CRUD, service operations, health checks, ConfigMap/Secret reads
- Attack: privileged containers, hostPath mounts, secret enumeration, RBAC escalation

---

### 08_Web_Server/ (121 MB, 8 files)

#### Files Present:
| File | Size | Content |
|------|------|---------|
| goodqueries.txt | 22.9 MB | 1,294,531 benign URL paths |
| badqueries.txt | 3.2 MB | 48,126 attack URL paths (SQLi, XSS, cmd injection, path traversal) |
| csic_bad_request.log | 88.8 MB | ~6,000 attack HTTP requests (Burp Suite XML) |
| csic_good_request.log | 5.8 MB | ~500 benign HTTP requests (Burp Suite XML) |
| Loghub_Apache/ | 0.4 MB | 2,000 Apache error log entries (structured) |

#### Format Detail:
- **goodqueries/badqueries**: Plain text, one URL path per line
  - Good: `/103886/`, `/rcanimal/`, `/catalog/product/5.html`
  - Bad: `/index.php?id=1' OR '1'='1`, `/<script>alert(1)</script>`, `/../../etc/passwd`
- **CSIC logs**: Burp Suite XML with `<item>` elements containing:
  ```
  time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment
  ```
- **Apache structured**: `LineId, Time, Level, Content, EventId, EventTemplate`

**Preprocessing Required:**
1. Parse CSIC XML files to extract structured HTTP fields
2. Combine goodqueries + badqueries into labeled dataset

#### Extractable Features for Web Server:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| url_length | URL/path | int | Total URL character count |
| url_entropy | URL/path | float | Shannon entropy |
| path_depth | URL/path | int | Count of '/' segments |
| has_query_string | URL | binary | Contains '?' |
| query_param_count | URL | int | Number of & parameters |
| query_length | URL query part | int | Query string length |
| has_special_chars | URL | binary | <, >, ', ", ;, --, etc. |
| special_char_count | URL | int | Count of suspicious characters |
| has_sql_keywords | URL/body | binary | SELECT, UNION, DROP, OR, AND, etc. |
| has_xss_patterns | URL/body | binary | <script, alert(, onerror=, etc. |
| has_path_traversal | URL | binary | ../, ..\, /etc/, /proc/ |
| has_command_injection | URL/body | binary | ;, |, &&, cat, ls, whoami, etc. |
| http_method_encoded | method | int | GET=0, POST=1, PUT=2, DELETE=3 |
| status_code | status | int | HTTP response code |
| response_length | responselength | int | Response size |
| content_type_encoded | mimetype | int | text/html=0, application/json=1, etc. |
| request_body_length | request body | int | POST body size |
| double_encoding_detected | URL | binary | %25xx patterns |

---

### 09_NetFlow/ (551 MB, 1 file)

#### Files Present:
| File | Size | Rows | Columns |
|------|------|------|---------|
| NF-UNSW-NB15-v3.csv | 550.6 MB | 2,365,424 | 55 |

#### Column Detail (55 columns):
```
FLOW_START_MILLISECONDS, FLOW_END_MILLISECONDS, IPV4_SRC_ADDR, IPV4_DST_ADDR,
L4_SRC_PORT, L4_DST_PORT, PROTOCOL, L7_PROTO, IN_BYTES, IN_PKTS, OUT_BYTES, OUT_PKTS,
TCP_FLAGS, FLOW_DURATION_MILLISECONDS, MIN_TTL, MAX_TTL, LONGEST_FLOW_PKT,
SHORTEST_FLOW_PKT, SRC_TO_DST_SECOND_BYTES, DST_TO_SRC_SECOND_BYTES,
RETRANSMITTED_IN_BYTES, RETRANSMITTED_IN_PKTS, RETRANSMITTED_OUT_BYTES,
RETRANSMITTED_OUT_PKTS, SRC_TO_DST_AVG_THROUGHPUT, DST_TO_SRC_AVG_THROUGHPUT,
NUM_PKTS_UP_TO_128_BYTES, NUM_PKTS_128_TO_256_BYTES, NUM_PKTS_256_TO_512_BYTES,
NUM_PKTS_512_TO_1024_BYTES, NUM_PKTS_1024_TO_1514_BYTES, NUM_PKTS_OVER_1514_BYTES,
TCP_WIN_MAX_IN, TCP_WIN_MAX_OUT, ICMP_TYPE, ICMP_IPV4_TYPE,
DNS_QUERY_ID, DNS_QUERY_TYPE, DNS_TTL, FTP_COMMAND_RET_CODE,
SRC_FRAGMENTS, DST_FRAGMENTS, CLIENT_TCP_FLAGS, SERVER_TCP_FLAGS,
SRC_TO_DST_IAT_MIN, SRC_TO_DST_IAT_MAX, SRC_TO_DST_IAT_AVG, SRC_TO_DST_IAT_STDDEV,
DST_TO_SRC_IAT_MIN, DST_TO_SRC_IAT_MAX, DST_TO_SRC_IAT_AVG, DST_TO_SRC_IAT_STDDEV,
Label, Attack
```

**Label Distribution:**
- Benign: 2,240K | Exploits: 43K | Fuzzers: 34K | Generic: 20K | Reconnaissance: 17K
- DoS: 6K | Backdoor: 5K | Shellcode: 2K | Analysis: 1K | Worms: 158

**DATA QUALITY ISSUES — CRITICAL:**
- ❌ `DST_TO_SRC_SECOND_BYTES`: 36,565 Inf values
- ❌ `SRC_TO_DST_SECOND_BYTES`: 14,162 Inf + 22,403 NaN values
- **FIX**: Replace Inf with column median, fill NaN with 0 (zero-duration flows)

#### Extractable Features for NetFlow:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| dst_port | L4_DST_PORT | int | Direct |
| src_port | L4_SRC_PORT | int | Direct |
| protocol | PROTOCOL | int | Direct (6=TCP, 17=UDP, 1=ICMP) |
| l7_proto | L7_PROTO | int | Application-layer protocol |
| in_bytes | IN_BYTES | int | Incoming bytes |
| out_bytes | OUT_BYTES | int | Outgoing bytes |
| byte_ratio | IN/(IN+OUT) | float | Direction ratio |
| total_bytes_log | log10(1+IN+OUT) | float | Log-scaled volume |
| in_packets | IN_PKTS | int | Packet count in |
| out_packets | OUT_PKTS | int | Packet count out |
| flow_duration | FLOW_DURATION_MILLISECONDS | int | Flow length |
| min_ttl | MIN_TTL | int | Minimum TTL |
| max_ttl | MAX_TTL | int | Maximum TTL |
| ttl_range | MAX-MIN | int | TTL variation |
| longest_pkt | LONGEST_FLOW_PKT | int | Largest packet |
| shortest_pkt | SHORTEST_FLOW_PKT | int | Smallest packet |
| pkt_size_range | longest-shortest | int | Packet size variation |
| tcp_flags | TCP_FLAGS | int | Bitfield |
| retransmit_ratio | retransmitted/total | float | Retransmission rate |
| avg_throughput | SRC_TO_DST_AVG_THROUGHPUT | float | Average bandwidth |
| iat_avg | SRC_TO_DST_IAT_AVG | float | Inter-arrival time |
| iat_stddev | SRC_TO_DST_IAT_STDDEV | float | IAT variation |
| pkt_size_dist | NUM_PKTS_* buckets | float[] | Packet size distribution (6 bins) |
| has_dns | DNS_QUERY_ID != 0 | binary | DNS flow flag |
| dns_query_type | DNS_QUERY_TYPE | int | DNS record type |
| has_ftp | FTP_COMMAND_RET_CODE != 0 | binary | FTP flow flag |

---

### 10_IDS_IPS/ (6.8 GB, 20 files)

#### Sub-datasets:

**A. CIC-IDS2018/ (6.6 GB, 10 CSV files, ~16.2M total rows, 80 cols)**
```
Dst Port, Protocol, Timestamp, Flow Duration, Tot Fwd Pkts, Tot Bwd Pkts,
TotLen Fwd Pkts, TotLen Bwd Pkts, Fwd Pkt Len Max/Min/Mean/Std,
Bwd Pkt Len Max/Min/Mean/Std, Flow Byts/s, Flow Pkts/s,
Flow IAT Mean/Std/Max/Min, Fwd IAT Tot/Mean/Std/Max/Min, Bwd IAT Tot/Mean/Std/Max/Min,
Fwd/Bwd PSH Flags, Fwd/Bwd URG Flags, Fwd/Bwd Header Len, Fwd/Bwd Pkts/s,
Pkt Len Min/Max/Mean/Std/Var, FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Cnt,
Down/Up Ratio, Pkt Size Avg, Fwd/Bwd Seg Size Avg, Fwd/Bwd Byts/Pkts/Blk Rate Avg,
Subflow Fwd/Bwd Pkts/Byts, Init Fwd/Bwd Win Byts, Fwd Act Data Pkts,
Fwd Seg Size Min, Active Mean/Std/Max/Min, Idle Mean/Std/Max/Min, Label
```
- Labels: Benign: 13.5M | DDOS-HOIC: 686K | DDoS-LOIC-HTTP: 576K | DoS-Hulk: 462K | Bot: 286K | FTP-BruteForce: 193K | SSH-Bruteforce: 188K | Infilteration: 162K | DoS-SlowHTTPTest: 140K | DoS-GoldenEye: 42K | DoS-Slowloris: 11K | DDOS-LOIC-UDP: 1.7K | Brute Force-Web: 611 | Brute Force-XSS: 230 | SQL Injection: 87

**DATA QUALITY:** `Flow Byts/s` and `Flow Pkts/s` have ~3,824 NaN per file — **replace with 0 (zero-duration flows)**

**B. CIC-IDS-2017/ (258 MB, 8 Parquet files, 2,313,810 total rows, 78 cols)**
Same feature set as CIC-IDS2018 with slightly different column naming:
- `Total Fwd Packets` vs `Tot Fwd Pkts`, `Flow Bytes/s` vs `Flow Byts/s`, etc.
- Labels: Benign: 1.98M | DoS Hulk: 173K | DDoS: 128K | DoS GoldenEye: 10K | FTP-Patator: 6K | DoS slowloris: 5K | DoS Slowhttptest: 5K | SSH-Patator: 3K | PortScan: 2K | Web Attack Brute Force: 1.5K | Bot: 1.4K | Web Attack XSS: 652 | Infiltration: 36 | Web Attack Sql Injection: 21 | Heartbleed: 11

**C. KDDTrain+.txt / KDDTest+.txt (21.5 MB combined, ~149K rows, 43 cols)**
```
duration, protocol_type, service, flag, src_bytes, dst_bytes, land, wrong_fragment, urgent,
hot, num_failed_logins, logged_in, num_compromised, root_shell, su_attempted, num_root,
num_file_creations, num_shells, num_access_files, num_outbound_cmds, is_host_login,
is_guest_login, count, srv_count, serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate,
same_srv_rate, diff_srv_rate, srv_diff_host_rate, dst_host_count, dst_host_srv_count,
dst_host_same_srv_rate, dst_host_diff_srv_rate, dst_host_same_src_port_rate,
dst_host_srv_diff_host_rate, dst_host_serror_rate, dst_host_srv_serror_rate,
dst_host_rerror_rate, dst_host_srv_rerror_rate, class, difficulty
```
- Classes: normal: 67K | neptune: 41K | satan: 4K | ipsweep: 4K | portsweep: 3K | smurf: 3K | nmap: 1.5K | back: 956 | teardrop: 892 | warezclient: 890 | + 12 more

#### Extractable Features for IDS/IPS (CIC-IDS2017/2018 shared):
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| dst_port | Dst Port | int | Direct |
| protocol | Protocol | int | Direct |
| flow_duration | Flow Duration | int | Direct in microseconds |
| fwd_pkt_count | Tot Fwd Pkts | int | Forward packet count |
| bwd_pkt_count | Tot Bwd Pkts | int | Backward packet count |
| fwd_bytes | TotLen Fwd Pkts | int | Forward byte count |
| bwd_bytes | TotLen Bwd Pkts | int | Backward byte count |
| byte_ratio | fwd/(fwd+bwd) | float | Direction ratio |
| fwd_pkt_len_mean | Fwd Pkt Len Mean | float | Average forward packet size |
| bwd_pkt_len_mean | Bwd Pkt Len Mean | float | Average backward packet size |
| flow_bytes_per_s | Flow Byts/s | float | Throughput (with NaN fix) |
| flow_pkts_per_s | Flow Pkts/s | float | Packet rate (with NaN fix) |
| flow_iat_mean | Flow IAT Mean | float | Inter-arrival time |
| flow_iat_std | Flow IAT Std | float | IAT variation |
| fwd_iat_mean | Fwd IAT Mean | float | Forward IAT |
| bwd_iat_mean | Bwd IAT Mean | float | Backward IAT |
| psh_flag | PSH Flag Cnt | int | Push flag count |
| syn_flag | SYN Flag Cnt | int | SYN flag count |
| rst_flag | RST Flag Cnt | int | Reset flag count |
| fin_flag | FIN Flag Cnt | int | FIN flag count |
| pkt_len_variance | Pkt Len Var | float | Packet size variance |
| down_up_ratio | Down/Up Ratio | float | Download/upload ratio |
| avg_pkt_size | Pkt Size Avg | float | Average packet size |
| init_fwd_win | Init Fwd Win Byts | int | Initial TCP window (fwd) |
| init_bwd_win | Init Bwd Win Byts | int | Initial TCP window (bwd) |
| active_mean | Active Mean | float | Active period duration |
| idle_mean | Idle Mean | float | Idle period duration |

---

### 11_Email/ (249 MB, 7 files)

#### Files Present:
| File | Size | Rows | Columns | Labels |
|------|------|------|---------|--------|
| CEAS_08.csv | 64.8 MB | 39K | 7 (sender, receiver, date, subject, body, label, urls) | 0: 17K, 1: 22K |
| Enron.csv | 43.4 MB | 30K | 3 (subject, body, label) | 0: 16K, 1: 14K |
| Ling.csv | 8.9 MB | 3K | 3 (subject, body, label) | 0: 2.4K, 1: 458 |
| Nazario.csv | 7.4 MB | 1.6K | 7 (sender, receiver, date, subject, body, urls, label) | ALL phishing (1) |
| Nigerian_Fraud.csv | 8.8 MB | 3.3K | 7 (sender, receiver, date, subject, body, urls, label) | ALL fraud (1) |
| SpamAssasin.csv | 14.2 MB | 5.8K | 7 (sender, receiver, date, subject, body, label, urls) | 0: 4K, 1: 1.7K |
| phishing_email.csv | 101.7 MB | 82K | 2 (text_combined, label) | 0: 40K, 1: 43K |

**Schema Inconsistency:** `phishing_email.csv` only has `text_combined` + `label` (no field split). CEAS/Nazario/Nigerian/SpamAssasin have 7 cols with `urls` column position varies. Enron/Ling have 3 cols.

#### Extractable Features for Email:
| Feature | Source | Type | Engineering |
|---------|--------|------|-------------|
| subject_length | subject | int | Character count of subject line |
| body_length | body/text_combined | int | Message body length |
| subject_entropy | subject | float | Shannon entropy |
| body_entropy | body | float | Shannon entropy |
| has_urls | urls/body | binary | Contains URL links |
| url_count | urls/body | int | Number of URLs |
| has_attachments | body | binary | Mentions of attachments |
| exclamation_count | subject+body | int | Urgency indicator |
| caps_ratio | subject+body | float | Proportion of uppercase |
| special_char_ratio | body | float | Special characters |
| has_html | body | binary | Contains HTML tags |
| has_urgency_keywords | subject+body | binary | "urgent", "immediately", "verify", "expire" |
| has_financial_keywords | body | binary | "bank", "account", "transfer", "password" |
| sender_domain | sender | string→int | Domain reputation encoding |
| sender_display_mismatch | sender | binary | Display name vs actual email mismatch |
| reply_to_mismatch | headers | binary | Reply-To differs from From |
| num_recipients | receiver | int | Count of recipients |

---

## 4. DATA QUALITY ISSUES & REQUIRED FIXES

### Critical (Must Fix Before Training)

| # | Dataset | Issue | Affected Rows | Fix |
|---|---------|-------|---------------|-----|
| 1 | 09_NetFlow | `DST_TO_SRC_SECOND_BYTES` has **36,565 Inf** values | 36,565 | Replace Inf with column median |
| 2 | 09_NetFlow | `SRC_TO_DST_SECOND_BYTES` has **14,162 Inf + 22,403 NaN** | 36,565 | Replace Inf with median, NaN with 0 |
| 3 | 10_IDS_IPS (2018) | `Flow Byts/s` and `Flow Pkts/s` have **~3,824 NaN per file** | ~38,240 total | Replace NaN with 0 (zero-duration flows) |
| 4 | 03_Firewall | **No header row** in UNSW-NB15_1.csv | all 700K | Prepend 49-column header |
| 5 | 03_Firewall | **UTF-8 BOM** corrupts first field | row 1 | Strip BOM bytes (EF BB BF) |

### Moderate (Should Fix)

| # | Dataset | Issue | Fix |
|---|---------|-------|-----|
| 6 | 06_CloudTrail | NaN in optional fields (31.8% requestParametersinstanceType) | Fill with "NONE" or use has_field binary feature |
| 7 | 08_Web_Server | CSIC files are Burp Suite XML, not CSV | Parse XML to extract HTTP fields |
| 8 | 02_Windows_Event | EVTX files need binary parsing | Use python-evtx library to extract events |
| 9 | 11_Email | Schema inconsistency across 7 files | Normalize to unified schema: subject, body, label, urls, sender |
| 10 | 05_DNS | `argencon.csv.gz` is duplicate of `dga_detection.csv` | Skip argencon, use dga_detection.csv only |
| 11 | 05_DNS | `dga_data.csv` is subset of `dga_detection.csv` | Skip dga_data.csv, use dga_detection.csv only |

---

## 5. UNIFIED FEATURE EXTRACTION PLAN

### Approach: Per-Log-Type Feature Extractors → Unified Feature Vector

Instead of the current one-size-fits-all 32-feature vector, the new design uses **log-type-aware feature extraction** with a shared core:

### Layer 1: Shared Core Features (always computed, all log types)

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 1 | hour_of_day | timestamp | 0-23 | Cyclic encoding: sin(2π·h/24), cos(2π·h/24) → 2 features |
| 2 | day_of_week | timestamp | 0-6 | Cyclic encoding: sin(2π·d/7), cos(2π·d/7) → 2 features |
| 3 | is_off_hours | timestamp | 0/1 | Weekends + 22:00-06:00 |
| 4 | log_type | event metadata | 0-10 | One-hot or embedding: syslog=0, windows=1, etc. |
| 5 | severity_numeric | severity field | 0-3 | INFO=0, WARNING=1, ERROR=2, CRITICAL=3 |
| 6 | message_length_log | log message | float | log10(1 + len(message)) |
| 7 | message_entropy | log message | float | Shannon entropy of message body |

**Shared core = 9 numeric features** (hour/day each produce 2 via cyclic encoding)

### Layer 2: Network Features (Firewall, NetFlow, IDS, DoH, CREMEv2 traffic)

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 8 | dst_port | destination port | 0-65535 | Bin into: well-known(0-1023), registered(1024-49151), ephemeral(49152+) |
| 9 | protocol_numeric | IP protocol | int | TCP=6, UDP=17, ICMP=1 |
| 10 | total_bytes_log | in+out bytes | float | log10(1 + total) |
| 11 | byte_ratio | in/(in+out) | 0-1 | Direction asymmetry |
| 12 | total_packets_log | in+out packets | float | log10(1 + total) |
| 13 | packet_ratio | in/(in+out) packets | 0-1 | Packet direction |
| 14 | flow_duration_log | duration | float | log10(1 + ms) |
| 15 | avg_pkt_size | total_bytes/total_pkts | float | Average packet size |
| 16 | pkt_size_variance | variance of pkt lengths | float | Size distribution width |
| 17 | iat_mean | inter-arrival time | float | Mean time between packets |
| 18 | iat_stddev | IAT standard deviation | float | IAT variation |
| 19 | tcp_syn_flag | SYN flag | 0/1 | Connection initiation |
| 20 | tcp_rst_flag | RST flag | 0/1 | Reset indicator |
| 21 | tcp_fin_flag | FIN flag | 0/1 | Connection termination |
| 22 | retransmit_ratio | retransmitted/total | 0-1 | Network quality |

**Network layer = 15 features**

### Layer 3: Authentication Features (Syslog, AD, Windows Event)

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 23 | auth_type_encoded | auth_type/logon_type | int | Label encoded |
| 24 | status_is_fail | status/EventID | 0/1 | Authentication failure |
| 25 | is_admin | username | 0/1 | Admin/root/SYSTEM account |
| 26 | src_dst_match | src==dst entity | 0/1 | Self-authentication |
| 27 | is_remote | logon_type/orientation | 0/1 | Remote access flag |
| 28 | fail_rate | aggregated | 0-1 | Rolling failure rate per entity |
| 29 | unique_targets | aggregated | int | Distinct destinations per source |
| 30 | event_frequency | aggregated | float | Events per time window |

**Auth layer = 8 features**

### Layer 4: DNS Features (DGA, DoH, DNS Exfiltration)

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 31 | domain_length | domain name | int | Total characters |
| 32 | domain_entropy | domain name | float | Shannon entropy |
| 33 | subdomain_depth | domain name | int | Label count (dots + 1) |
| 34 | digit_ratio | domain name | 0-1 | Numeric character proportion |
| 35 | max_consonant_run | domain name | int | Longest consonant sequence |
| 36 | bigram_frequency | domain name | float | English-likeness score |
| 37 | has_hex_pattern | domain name | 0/1 | Hex-encoded subdomain |
| 38 | tld_risk | domain TLD | float | Risk score by TLD |

**DNS layer = 8 features**

### Layer 5: Web/HTTP Features (Web Server, CloudTrail API calls)

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 39 | url_length | URL/path | int | Total characters |
| 40 | url_entropy | URL/path | float | Shannon entropy |
| 41 | query_param_count | URL query | int | Number of parameters |
| 42 | has_sql_pattern | URL/body | 0/1 | SQL injection indicators |
| 43 | has_xss_pattern | URL/body | 0/1 | XSS indicators |
| 44 | has_traversal | URL | 0/1 | Path traversal |
| 45 | http_method | method | int | GET=0, POST=1, PUT=2, DELETE=3 |

**Web layer = 7 features**

### Layer 6: Email Features

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 46 | subject_length | subject | int | Character count |
| 47 | body_length | body | int | Character count (log scaled) |
| 48 | subject_entropy | subject | float | Shannon entropy |
| 49 | url_count | body/urls | int | Embedded URL count |
| 50 | caps_ratio | subject+body | 0-1 | SHOUTING detection |
| 51 | has_urgency | subject+body | 0/1 | Urgency keyword flag |
| 52 | has_financial | body | 0/1 | Financial keyword flag |

**Email layer = 7 features**

### Layer 7: Cloud/API Features

| # | Feature | Source | Range | Notes |
|---|---------|--------|-------|-------|
| 53 | event_name_encoded | API call name | int | Top-50 label encoded |
| 54 | is_sensitive_service | service | 0/1 | IAM/STS/KMS/Secrets |
| 55 | is_read_only | event type | 0/1 | Read vs write |
| 56 | has_error | error code | 0/1 | API call failed |
| 57 | identity_type_encoded | identity | int | Root/IAMUser/AssumedRole |
| 58 | is_root | identity | 0/1 | Root account usage |

**Cloud layer = 6 features**

### Total Feature Budget: 60 features across 7 layers
- Every log type gets Layer 1 (9 shared features)
- Each log type activates its relevant layers
- Inactive layers are zero-filled (or masked for AE training)

### Feature Vector Per Log Type:

| Log Type | Layers Used | Active Features | Zero-Filled |
|----------|-------------|-----------------|-------------|
| Syslog | 1 + 3 | 17 | 43 |
| Windows Event | 1 + 3 | 17 | 43 |
| Firewall | 1 + 2 | 24 | 36 |
| Active Directory | 1 + 3 | 17 | 43 |
| DNS (DGA) | 1 + 4 | 17 | 43 |
| DNS (DoH/flow) | 1 + 2 + 4 | 32 | 28 |
| Cloud/AWS | 1 + 7 | 15 | 45 |
| Web Server | 1 + 5 | 16 | 44 |
| NetFlow | 1 + 2 | 24 | 36 |
| IDS/IPS | 1 + 2 | 24 | 36 |
| Email | 1 + 6 | 16 | 44 |

---

## 6. CROSS-DATASET FEATURE ALIGNMENT

### Column Name Normalization Map

Network bytes across datasets:
| Dataset | Src Bytes Col | Dst Bytes Col | Duration Col |
|---------|--------------|--------------|--------------|
| Firewall (UNSW-NB15) | sbytes | dbytes | dur |
| NetFlow (NF-UNSW-NB15) | IN_BYTES | OUT_BYTES | FLOW_DURATION_MILLISECONDS |
| CIC-IDS 2018 | TotLen Fwd Pkts | TotLen Bwd Pkts | Flow Duration |
| CIC-IDS 2017 | Fwd Packets Length Total | Bwd Packets Length Total | Flow Duration |
| DoH (CIRA-CIC) | FlowBytesSent | FlowBytesReceived | Duration |
| CREMEv2 Traffic | SrcBytes | DstBytes | Dur |
| KDD | src_bytes | dst_bytes | duration |

Protocol across datasets:
| Dataset | Protocol Col | Values |
|---------|-------------|--------|
| Firewall | proto | tcp, udp, arp, ospf, ... (string) |
| NetFlow | PROTOCOL | 6, 17, 1, ... (numeric) |
| CIC-IDS 2018 | Protocol | 6, 17, ... (numeric) |
| CREMEv2 Traffic | Proto_tcp, Proto_udp, Proto_icmp | one-hot encoded |
| KDD | protocol_type | tcp, udp, icmp (string) |

Label column normalization:
| Dataset | Label Col | Positive Class | Encoding |
|---------|-----------|---------------|----------|
| Syslog (LANL) | label | suspicious, attack | string |
| Syslog (CREMEv2) | Label | Attack | string |
| Firewall | label + attack_cat | 1 + category name | int + string |
| AD (LANL) | label | attack, suspicious | string |
| DNS DGA | label | non-"normal.alexa" | string |
| DoH | DoH | True | boolean |
| CloudTrail | label + attack_tactic | attack + tactic name | string |
| Web | plain text files | bad file = attack | file-based |
| NetFlow | Label + Attack | non-Benign | string |
| CIC-IDS | Label | non-Benign | string |
| KDD | class | non-normal | string |
| Email | label | 1 | int |

**Unified label:** All → binary `is_malicious` (0/1) + `attack_type` (string category)

---

## 7. PREPROCESSING PIPELINE

### Step-by-step per dataset:

#### Phase 1: Raw Data Cleaning
```
1. Firewall: Add header row, strip UTF-8 BOM
2. NetFlow: Replace Inf→median, NaN→0 in SECOND_BYTES columns
3. CIC-IDS2018: Replace NaN→0 in Flow Byts/s, Flow Pkts/s
4. Web Server: Parse CSIC XML → extract HTTP fields to CSV
5. Windows Event: Parse EVTX files → extract fields to CSV
6. Email: Normalize schemas → unified (subject, body, label, urls, sender_domain)
7. DNS: Skip duplicate files (argencon.csv.gz, dga_data.csv)
8. CloudTrail: Fill NaN optional fields with "NONE"
```

#### Phase 2: Feature Extraction (per log type)
```
For each dataset:
  1. Load cleaned data
  2. Extract Layer 1 features (shared core)
  3. Extract log-type-specific layer features
  4. Zero-fill remaining layers
  5. Normalize label → is_malicious (0/1) + attack_type
  6. Save as standardized Parquet: [60 features + is_malicious + attack_type + source_dataset]
```

#### Phase 3: Dataset Assembly
```
1. Concatenate all standardized Parquet files
2. Stratified sampling to balance:
   - Each log type contributes proportionally
   - Attack types balanced within each log type
   - Target: ~500K-1M total training rows
3. Split: 80% train / 10% validation / 10% test
4. Feature scaling: Fit StandardScaler on train set only
5. Save scaler + split datasets
```

#### Phase 4: Model Training
```
1. LightGBM: Train on full 60-feature vector with is_malicious label
2. Autoencoder: Train on benign-only data with active-layer masking
   - Mask zero-filled layers during reconstruction loss
   - Only reconstruct features that are actually populated for each log type
3. Ensemble: Calibrate weights on validation set
```

---

## 8. TRAINING READINESS MATRIX

| # | Category | Files | Total Rows | Benign | Attack | Attack Types | Quality |
|---|----------|-------|------------|--------|--------|--------------|---------|
| 01 | Syslog | 3 datasets | 11,099K | 7.8M | 3.3M | 10 MITRE tactics (CREMEv2) | ✅ Ready |
| 02 | Windows Event | 1 CSV + EVTX | 4,633+ | ~40MB EVTX | 4,633 + 278 EVTX | 8 MITRE tactics | ⚠️ Needs EVTX parsing |
| 03 | Firewall | 1 CSV | 700K | 678K | 22K | 9 categories | ⚠️ Add header + strip BOM |
| 04 | Active Directory | 1 CSV | 504K | 500K | 4.1K | attack + suspicious | ✅ Ready |
| 05 | DNS | 3 sub-datasets | 4.1M | 1.9M | 2.2M | 53 DGA + DoH + exfil | ✅ Ready |
| 06 | Cloud/AWS | 1 CSV + 35 JSON | 1.94M | 499K | 1.44M susp + 281 atk | 10 MITRE tactics | ✅ Ready (handle NaN) |
| 07 | Kubernetes | 0 | 0 | 0 | 0 | — | ❌ Empty |
| 08 | Web Server | 4 files | 1.46M | 1.3M | 160K | SQLi, XSS, cmd-inj, traversal | ⚠️ Parse XML + combine |
| 09 | NetFlow | 1 CSV | 2.37M | 2.24M | 125K | 9 categories | ⚠️ Fix Inf/NaN |
| 10 | IDS/IPS | 3 sub-datasets | 18.7M | 15.5M | 3.2M | DoS, DDoS, Brute, Bot, etc. | ⚠️ Fix NaN |
| 11 | Email | 7 CSVs | 165K | 80K | 85K | spam + phishing + fraud | ⚠️ Normalize schemas |
| | **TOTAL** | | **~40.9M** | **~29.5M** | **~11.4M** | | |

---

## 9. KEY DECISIONS FOR NEXT PHASE

1. **Feature vector size**: 60 features (up from 32) with layer-based activation
2. **Model architecture**: Keep LightGBM + Autoencoder ensemble but retrain from scratch
3. **Autoencoder fix**: Use per-log-type masking instead of global feature masking
4. **Training set target**: ~500K-1M stratified rows (from 40.9M available)
5. **Priority order for preprocessing scripts**:
   - P0: Firewall (header+BOM), NetFlow (Inf/NaN), CIC-IDS (NaN)
   - P1: DNS DGA (feature engineering), AD (ready), Syslog CREMEv2 (ready)
   - P2: CloudTrail, Email normalization
   - P3: EVTX parsing, CSIC XML parsing
   - P4: Kubernetes synthetic generation

---

*This report supersedes the previous v1 audit. All file references verified against current disk state as of June 2025.*
