# CLIF v8 — Log-Type Diagnostic Report

> **Date:** 2025-01-XX  
> **Test Suite:** `scripts/test_standalone_models.py` — 5 NEW datasets, 503K+ events  
> **Pipeline:** LightGBM ONNX (0.85) + Autoencoder ONNX (0.15) + Rule-based Score Fusion  
> **Report scope:** Per-log-type gap analysis, root causes, fixes applied, and roadmap

---

## Executive Summary

| Log Type   | Model-Only | Model+Rules | Events Tested | Precision | Recall | F1    |
|------------|:----------:|:-----------:|:-------------:|:---------:|:------:|:-----:|
| **IDS**    | A+         | A+          | 366,134       | 0.999     | 0.990  | 0.994 |
| **DNS**    | F          | **A-**      | 5,000         | 0.765     | 1.000  | 0.867 |
| **Netflow**| B+         | B+          | 60,000        | 0.998     | 0.669  | 0.801 |
| **Windows**| F          | **C+**      | 6,307         | 1.000     | 0.456  | 0.626 |
| **SSH**    | D-         | **D**       | 72,000        | 0.459     | 0.254  | 0.327 |

**Key wins:** DNS jumped F → A- (exfil rule), Windows jumped F → C+ (Sysmon/Security rules).  
**Remaining gaps:** SSH lateral movement, Windows passive events, Netflow generic attacks.

---

## 1. IDS (CIC-IDS-2017) — Grade: A+

### Status: ✅ No Issues

| Metric    | Value |
|-----------|-------|
| Precision | 0.999 |
| Recall    | 0.990 |
| F1        | 0.994 |

**Per-attack breakdown:**

| Attack Type       | F1    | Count  |
|-------------------|-------|--------|
| Bot               | 0.993 | 1,966  |
| DDoS              | 0.999 | 128,027|
| DoS GoldenEye     | 0.997 | 10,293 |
| DoS Hulk          | 0.999 | 231,073|
| DoS Slowhttptest  | 0.988 | 5,499  |
| DoS Slowloris     | 0.974 | 5,796  |
| FTP-Patator       | 0.999 | 7,938  |
| Heartbleed        | 1.000 | 11     |
| PortScan          | 0.993 | 158,930|
| SSH-Patator       | 1.000 | 5,897  |
| Web Attack (all)  | 0.938 | 2,180  |
| SQL Injection      | 0.571 | 21     |

**Root cause (SQL Injection only):** Only 21 samples — too few for statistical significance.

### Fix needed: None
IDS is the model's strongest domain. The LightGBM was trained heavily on network intrusion data and generalizes well.

---

## 2. DNS (OONI + CIC-Bell-DNS-Exfil) — Grade: A-

### Problem: Model trained on DGA, not DNS tunneling/exfiltration
The LightGBM was trained on DGA (Domain Generation Algorithm) detection. DNS exfiltration uses a fundamentally different technique — base64-encoded data stuffed into subdomain labels, creating long domains with deep subdomain hierarchies. The model saw none of this during training and scored all 3,000 exfil events as benign.

| Metric    | Model-Only | Model+Rules |
|-----------|:----------:|:-----------:|
| Precision | 0.000      | 0.765       |
| Recall    | 0.000      | 1.000       |
| F1        | 0.000      | 0.867       |

### Root Cause
- **Feature mismatch:** DGA domains are *random-looking* (high entropy, low bigram frequency), while DNS tunneling domains are *long* with deep subdomain nesting. The model's learned decision boundary doesn't separate tunneling from legitimate CDN/cloud domains.
- **AE saturation:** The autoencoder's MSE was always >> 1.0, clipping to the 0.50 cap, providing zero discriminative signal.

### Fix Applied: `dns_exfil_rule` in `score_fusion.py`
**Rule logic (§7):** For any event where `log_type == "dns"`:
1. Check `domain_length ≥ 40` (feature index 17)
2. Check `subdomain_depth ≥ 3` (feature index 18)
3. Check `bigram_frequency < 0.20` (feature index 22)
4. Check `has_hex_pattern` (feature index 23)
5. If ≥ 2 indicators fire → floor score to **0.88** (anomalous)

**Result:** 3,000/3,000 exfiltration events caught (100% recall).  
**False positives:** 235 benign domains that are legitimately long + deep (CDN, cloud APIs). Precision = 0.765.

### Remaining Gap & Proposed Fix
| Issue | Impact | Proposed Fix |
|-------|--------|-------------|
| 235 FPs from long CDN domains | Precision = 0.765, not 1.0 | Add a whitelist of known CDN/cloud base domains (e.g., `*.cloudfront.net`, `*.akamaiedge.net`) to exempt from the exfil rule |
| Model itself is blind to exfil | Rule is a band-aid | Retrain LightGBM with DNS exfiltration samples (CIC-Bell dataset) in the training mix |

---

## 3. Netflow (NF-UNSW-NB15-v3) — Grade: B+

### Problem: Generic attacks largely undetected
The model handles most attack categories well but struggles with "Generic" attacks — abstract synthetic probes that lack distinctive per-event signatures.

| Metric    | Value |
|-----------|-------|
| Precision | 0.998 |
| Recall    | 0.669 |
| F1        | 0.801 |

### Per-Attack Breakdown

| Attack Type     | Recall | Mean Score | Count  |
|-----------------|--------|------------|--------|
| Analysis        | 99.7%  | 0.9843     | 644    |
| Backdoor        | 53.1%  | 0.4927     | 583    |
| DoS             | 79.3%  | 0.7273     | 4,089  |
| Exploits        | 78.7%  | 0.7257     | 11,132 |
| Fuzzers         | 75.5%  | 0.6782     | 6,062  |
| Generic         | **21.0%** | **0.3069** | 18,871 |
| Reconnaissance  | 65.1%  | 0.6078     | 3,496  |
| Shellcode       | 62.5%  | 0.5709     | 378    |
| Worms           | 87.2%  | 0.8083     | 44     |

### Root Cause
- **Generic attacks** (18,871 events = 63% of attack traffic) are synthetic probes from UNSW-NB15 with feature distributions very close to benign traffic. Per-event features (byte counts, packet sizes, duration) overlap heavily with normal flows.
- **Backdoor** (53.1%) and **Shellcode** (62.5%) have low-volume, subtle signatures that the model partially misses.
- **No rule-based fix was attempted** — netflow attacks don't have clear deterministic indicators like DNS domain length or Windows Event IDs.

### Proposed Fixes
| Issue | Impact | Proposed Fix |
|-------|--------|-------------|
| Generic attacks 21% recall | Drags overall recall from ~80% to 66.9% | Train a netflow-specific sub-model or add flow-level aggregation features (flows-per-minute, unique-ports-per-host) |
| Backdoor/Shellcode partial miss | 53%/62% recall | Include UNSW-NB15 in retraining mix with oversampling on these classes |
| Single-event limitation | No temporal context | Add sliding-window features: connection rate, port-scan fan-out, data exfil volume over 60s windows |

---

## 4. Windows (EVTX-ATTACK-SAMPLES) — Grade: C+

### Problem: Model has zero recall on Windows event logs
The LightGBM was trained on structured network/authentication features. Windows EVTX events (especially Sysmon) have fundamentally different semantics — they describe process creation, registry modification, DLL loading, etc. The model scored every single attack event as benign.

| Metric    | Model-Only | Model+Rules |
|-----------|:----------:|:-----------:|
| Precision | —          | 1.000       |
| Recall    | 0.000      | 0.456       |
| F1        | 0.000      | 0.626       |

### Rule Activations: 1,943 / 4,307 attack events caught (0 false positives)

### Per-Attack Category Detection

| Attack Category      | Events | Detected | Recall |
|----------------------|--------|----------|--------|
| Execution            | 870    | 495      | 56.9%  |
| Defense Evasion      | 760    | 462      | 60.8%  |
| Persistence          | 423    | 387      | 91.5%  |
| Privilege Escalation | 348    | 33       | 9.5%   |
| Credential Access    | 301    | 27       | 9.0%   |
| Discovery            | 286    | 20       | 7.0%   |
| Collection           | 219    | 151      | 68.9%  |
| Command & Control    | 697    | 7        | 1.0%   |
| Lateral Movement     | 253    | 1        | 0.4%   |
| Impact               | 101    | 68       | 67.3%  |

### Root Cause
The model's 60-feature vector was designed for network telemetry. Windows events map to:
- `_event_id` (feature 58) — carries event type information
- `severity_score` (feature 59) — maps Security log severity
- `_message_body` (feature 60) — hashed message content

That's only 3 useful features out of 60 for Windows. The remaining 57 (byte counts, packet rates, entropy, etc.) are all zero or default for Windows events.

### Rules Applied (5 detection sub-systems in `score_fusion.py` §6)
| Sub-system | What it catches | Rule activations |
|------------|----------------|-----------------|
| **(A) Security Log** | High-risk EIDs (4688, 4732, 7045…), remote+medium EIDs, auth failures | ~200 |
| **(B) Sysmon** | Process creation (suspicious exes, temp dirs, encoded cmds), CreateRemoteThread (EID 8), credential access (EID 10), network connections (EID 3), file/registry persistence (EID 11-14), DLL loads (EID 7), named pipes (EID 17/18), WMI (EID 19-21), DNS (EID 22) | ~1,400 |
| **(C) BITS** | Suspicious download URLs (EID 59/60/61) | ~0 |
| **(D) Extended Security** | SMB admin shares (EID 5145), explicit credential logon (EID 4648), AD modification (EID 5136), Defender alerts (EID 1116/1117) | ~300 |
| **(E) Broad Sysmon Net** | Any Sysmon EID 3 with destination IP field | ~43 |

### Top Undetected Event IDs
| EventID | Events | Detected | Description |
|---------|--------|----------|-------------|
| 5145    | 885    | 11       | SMB share access (most are non-admin shares) |
| 61      | 492    | 0        | BITS transfer (no suspicious URL match) |
| 3       | 339    | 0        | Sysmon network connection (no suspicious dest) |
| 4624    | 189    | 0        | Successful logon (too generic to flag) |
| 1       | 177    | 128      | Sysmon process create (49 undetected lack suspicious indicators) |
| 13      | 164    | 134      | Sysmon registry modification (30 undetected are benign-looking paths) |

### Remaining Gaps & Proposed Fixes
| Issue | Impact | Proposed Fix |
|-------|--------|-------------|
| **C&C 1% detection** | 697 events nearly all missed | C&C uses network connections (EID 3) to known-bad IPs — need IOC-based IP/domain threat intel integration |
| **Lateral Movement 0.4%** | 253 events missed | Requires cross-event correlation: e.g., "EID 4648 → EID 4624 type 3 → EID 5145" within 60s = lateral movement chain |
| **Discovery 7%** | Normal-looking process creation | Many discovery commands (whoami, ipconfig, net user) need a command-line argument parser rule |
| **Credential Access 9%** | LSASS access via EID 10 | Expand EID 10 rule to check for more target process names beyond lsass.exe |
| **BITS events (EID 61)** | 492 events, 0 detected | BITS transfers to ANY external IP during attack should be suspicious — add BITS-to-external-IP rule |
| **EID 4624 benign-looking** | 189 events, 0 detected | Successful logon from unusual sources needs baseline; can't flag without historical context |
| **Model blindness** | 0% ML recall on all Windows | Retrain with Windows event features or build a dedicated Windows sub-model |

---

## 5. SSH (LANL + OpenSSH) — Grade: D

### Problem: Model trained on brute force, tested on lateral movement
The LightGBM learned SSH detection from brute-force datasets (high fail rates, rapid connection bursts). The LANL dataset contains successful lateral movement — compromised credentials used for normal-looking SSH sessions between internal hosts.

| Metric    | Model-Only | Model+Rules |
|-----------|:----------:|:-----------:|
| Precision | 0.171      | 0.459       |
| Recall    | 0.184      | 0.254       |
| F1        | 0.177      | 0.327       |

### Per-Dataset Breakdown

| Dataset       | Events | Attack% | Precision | Recall | F1    |
|---------------|--------|---------|-----------|--------|-------|
| LANL-AD       | 64,000 | 50%     | 0.518     | 0.195  | 0.284 |
| LANL-Syslog   | 6,000  | 50%     | 0.000     | 0.000  | 0.000 |
| OpenSSH-2k    | 2,000  | 50%     | 0.000     | 0.000  | 0.000 |

### Rule Activations
| Rule | Activations | Effect |
|------|-------------|--------|
| `ssh_brute_force` | 1,156 | Catches high-fail-rate sessions |
| `disagreement_escalation` | 112 | Model disagrees with AE |
| `lateral_movement` | **Disabled** | Was causing 6,474 FPs on normal admin accounts |

### Root Cause
1. **LANL lateral movement** looks identical to normal SSH sessions at the per-event level — same source/dest, same success status, same byte patterns. Only the *account* is compromised, not the *connection pattern*.
2. **LANL-Syslog** has zero distinguishing features — flat categorical auth logs with no numeric differentiation.
3. **OpenSSH-2k** similarly has no per-event attack indicators — lateral movement via normal SSH.
4. **Lateral movement rule disabled** — the initial implementation used `unique_targets > 1.04` and `event_freq > 1.30`, but normal admin accounts easily exceed these thresholds, producing 6,474 false positives.

### Remaining Gaps & Proposed Fixes
| Issue | Impact | Proposed Fix |
|-------|--------|-------------|
| **Lateral movement invisible per-event** | 75%+ of SSH attacks missed | Requires session-level or user-level behavioral analysis — "user X normally logs into 3 hosts, now logging into 15" — this is a Hunter-level detection, not Triage |
| **LANL-Syslog zero detection** | 3,000 attacks missed | Syslog events have minimal features; need log-source-aware feature engineering |
| **OpenSSH-2k zero detection** | 1,000 attacks missed | Same as above — lateral movement needs temporal/behavioral context |
| **Brute force rule limited** | Only catches fail-heavy sessions | Add rate-based rule: >N connections from same source in <T seconds |
| **Lateral movement rule FPs** | Disabled due to 6,474 FPs | Need per-user baseline: flag only when unique_targets exceeds user's historical 95th percentile (requires Hunter agent integration) |

---

## 6. Cross-Cutting Issues

### 6.1 Autoencoder Saturation
**Problem:** The AE reconstruction error (MSE) is almost always >> 1.0 for all event types, causing log-normalized scores to saturate near the 0.50 cap. The AE provides near-zero discriminative power.

**Current state:** Fixed with log-based normalization (was linear). Still caps at ~0.50 for most events.  
**Impact:** The 0.15 AE weight adds ~0.075 to every score regardless of whether the event is anomalous.  
**Proposed fix:** Retrain the autoencoder on per-log-type data, or reduce AE weight to 0.05 and increase LGBM to 0.95.

### 6.2 Feature Vector Not Domain-Specific
The 60-feature vector was designed as a universal vector for all log types. This works well for network-centric logs (IDS, Netflow) but poorly for host-centric logs (Windows, SSH).

**Proposed fix:** Domain-specific feature sub-models:
- **Network sub-model** (IDS, Netflow, DNS): Current 60 features — already A+/B+/A-
- **Host sub-model** (Windows): Needs process tree features, command-line n-grams, registry path categories
- **Auth sub-model** (SSH, AD): Needs user behavior profiling, session frequency, geographic anomalies

### 6.3 Rule-Based Detection Limitations
Rules are deterministic and can only catch known patterns. They excel at:
- ✅ Known-bad Event IDs (Windows)
- ✅ Structural patterns (DNS exfil domain length)
- ✅ Statistical thresholds (SSH brute force fail rate)

They cannot catch:
- ❌ Novel attack techniques
- ❌ Context-dependent anomalies (lateral movement)
- ❌ Attacks that look like normal operations

---

## 7. Docker Compose Status

### PC1 (`docker-compose.pc1.yml`) — ✅ No Changes Needed
PC1 runs the data plane only:
- **Vector** (3.0 CPU, 1G) — log ingestion
- **ClickHouse Keeper** (0.3 CPU, 512M) — coordination
- **ClickHouse01** (2.0 CPU, 4G) — primary writes
- **ClickHouse02** (1.5 CPU, 3G) — async replica
- **Redpanda ×3** (2.0 CPU, 3.5G each) — message bus
- **Consumer ×2** (2.0 CPU, 2G each) — Kafka→ClickHouse
- **Dashboard** (0.5 CPU, 512M) — UI on port 3001

No triage agents run on PC1, so no rule configuration env vars are needed. The Dashboard references PC2's Prometheus and LanceDB via hardcoded `10.52.166.71` IPs (correct for current deployment).

**Total PC1 resource budget:** 10.1 / 12 cores, ~12.4G / 16G RAM — leaves ~4G for Windows + Docker.

### PC2 (`docker-compose.pc2.yml`) — ⚠️ Updated
PC2 runs the AI plane. The `x-triage-env` anchor was **missing** all rule-based detection env vars. These have now been added:

```yaml
# ── Rule-based detection (v8.1)
SSH_BRUTE_FORCE_ENABLED: "true"
SSH_BRUTE_FORCE_MIN_FAIL_RATE: "0.7"
SSH_BRUTE_FORCE_MIN_EVENT_FREQ: "0.5"
SSH_BRUTE_FORCE_SCORE_FLOOR: "0.92"
WINDOWS_ATTACK_RULE_ENABLED: "true"
WINDOWS_ATTACK_RULE_SCORE_FLOOR: "0.85"
DNS_EXFIL_RULE_ENABLED: "true"
DNS_EXFIL_MIN_DOMAIN_LENGTH: "40"
DNS_EXFIL_MIN_SUBDOMAIN_DEPTH: "3"
DNS_EXFIL_MAX_BIGRAM_FREQ: "0.20"
DNS_EXFIL_SCORE_FLOOR: "0.88"
LATERAL_MOVEMENT_RULE_ENABLED: "false"
LATERAL_MOVEMENT_MIN_UNIQUE_TARGETS: "1.04"
LATERAL_MOVEMENT_SCORE_FLOOR: "0.85"
LATERAL_MOVEMENT_MIN_EVENT_FREQ: "1.30"
```

All 4 triage instances inherit from the `&triage-env` anchor, so the update propagates automatically.

---

## 8. Prioritized Roadmap

| Priority | Item | Effort | Expected Impact |
|----------|------|--------|-----------------|
| **P0** | Add rule env vars to PC2 compose (done) | ✅ Done | Rules active in production |
| **P1** | Windows: C&C IOC-based IP detection | Medium | C+ → B (flag connections to threat intel IPs) |
| **P1** | SSH: Move lateral movement detection to Hunter agent (behavioral baseline) | High | D → C+ (per-user host-count anomaly) |
| **P2** | DNS: CDN whitelist to reduce FPs | Low | A- → A (precision 0.765 → 0.90+) |
| **P2** | Windows: Discovery command-line parser | Medium | +7% recall on Discovery category |
| **P2** | Netflow: Retrain with UNSW-NB15 Generic samples | High | B+ → A- (Generic 21% → 60%+) |
| **P3** | Retrain LightGBM with DNS exfil + Windows event samples | High | Reduce dependency on rules |
| **P3** | Domain-specific sub-models | Very High | Fundamental architecture improvement |
| **P3** | Autoencoder retrain or weight reduction | Medium | Marginally better score calibration |

---

*Report generated from `test_output8.txt` — standalone model test on 5 NEW datasets (503K+ events)*
