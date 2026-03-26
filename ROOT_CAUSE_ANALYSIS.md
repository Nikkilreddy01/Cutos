# CLIF v8 — ROOT CAUSE ANALYSIS REPORT
## Model Performance Diagnostic

**Date**: Based on test_output8.txt + test_output_new.txt results  
**Models**: LightGBM (lgbm_v8.onnx, 4421KB) + Autoencoder (autoencoder_v8.onnx, 303KB)  
**Ensemble**: Combined = 0.85 × LGBM + 0.15 × AE(capped@0.50)  
**Thresholds**: suspicious=0.40, anomalous=0.90

---

## EXECUTIVE SUMMARY

**The autoencoder is functionally dead.** It contributes a maximum of 0.075 to the combined score (0.15 weight × 0.50 cap), and is saturated at the cap for most log types. The AE provides zero discriminative power.

**The LightGBM drives all detection** (85% weight) but has severe generalization gaps. It was trained on 18 datasets combined (F1=0.9447), but performance varies from A+ (IDS) to F (Windows, AD Auth) depending on whether the test distribution matches training data.

**Feature extraction is fundamentally sparse.** Each log type only populates 15–24 of 60 features (25–40%), with 60–75% always zero. This limits what either model can learn.

---

## 1. AUTOENCODER IS DEAD WEIGHT

### Evidence: AE Score Distributions

| Dataset | AE Benign Mean | AE Attack Mean | AE Separation | Verdict |
|---------|---------------|---------------|---------------|---------|
| **Windows** (EVTX) | 0.5000 | 0.5000 | **0.0000** | Saturated — identical |
| **IDS** (CIC-2017) | 0.5000 | 0.5000 | **0.0000** | Saturated — identical |
| **Netflow** (UNSW) | 0.4053 | 0.4632 | 0.0579 | Near-saturated — useless |
| **DNS** | 0.4055 | 0.4707 | 0.0652 | Near-saturated — useless |
| **SSH/Auth** | 0.1968 | 0.2658 | 0.0690 | Some spread, but no threshold works |
| **Email** (CEAS) | AE @0.40: P=0.618, R=0.239 | — | — | Low recall — can't detect |
| **Email** (Enron) | AE @0.40: P=0.562, R=0.082 | — | — | Near-blind |
| **KDD** | AE @0.40: P=0.569, R=1.000 | — | — | Flags everything — no discrimination |
| **Stratus CT** | AE @0.40: P=0.237, R=1.000 | — | — | Flags everything — no discrimination |

### Root Cause: Zero-Feature Saturation

The AE architecture is 60→192→128→16→128→192→60. Each log type only uses 15–24 features; the remaining 36–45 are always zero. After Z-score scaling, these zeros become large negative z-scores (e.g., if mean=0.5, std=0.3, then 0 → z = -1.67). The AE cannot reconstruct these massive zero-blocks, producing uniformly high MSE for ALL events — benign and attack alike.

**With AE_SCORE_CAP=0.50**, almost everything hits the cap. The AE contributes a flat `0.15 × 0.50 = 0.075` to every event's combined score, regardless of whether it's malicious.

### Contribution Math
```
Max AE contribution to combined score: 0.15 × 0.50 = 0.075  
At threshold 0.40: LGBM alone must produce ≥ 0.38 (since 0.85×0.38 + 0.075 ≈ 0.40)
At threshold 0.90: LGBM alone must produce ≥ 0.97 (since 0.85×0.97 + 0.075 ≈ 0.90)
```

**Conclusion**: The AE adds constant noise. Removing it entirely would have zero impact on detection quality.

---

## 2. LGBM PERFORMANCE — STRONG ON IDS/NETFLOW, BLIND ON EVERYTHING ELSE

### LGBM Score Distributions by Dataset

| Dataset | LGBM Benign Mean | LGBM Attack Mean | Separation | LGBM @0.40 F1 | Grade |
|---------|-----------------|-----------------|------------|--------------|-------|
| **IDS** (CIC-2017) | 0.0204 | **0.9854** | +0.9650 | 0.994 | **A+** |
| **Netflow** (UNSW) | 0.0081 | **0.6161** | +0.6080 | 0.802 | **B+** |
| **Email** (CEAS-08) | 0.4300 | 0.7754 | +0.3454 | 0.803 | B+ |
| **Email** (Enron) | **0.4705** | 0.6026 | +0.1321 | 0.560 | C |
| **Email** (SpamAsn) | **0.5299** | 0.6927 | +0.1628 | 0.489 | C- |
| **KDD** (NSL-KDD) | 0.1577 | 0.3736 | +0.2159 | 0.494 | C- |
| **Stratus CT** | 0.0832 | 0.2556 | +0.1724 | 0.323 | D |
| **SSH/Auth** | 0.0317 | 0.1166 | +0.0849 | 0.205 | D- |
| **Windows** (EVTX) | 0.0043 | **0.0285** | +0.0242 | 0.012 | **F** |
| **DNS** | **0.4156** | **0.0422** | **-0.3734** | 0.000 | **F** |
| **AD Auth** (LANL) | 0.0629 | **0.0580** | **-0.0049** | 0.000 | **F** |

### Key Observations

1. **IDS/Netflow: Excellent** — LGBM has massive attack-vs-benign separation (0.6–0.97). These log types use 24/60 features (Layer 2 Network) which are highly discriminative (byte counts, packet stats, flags, etc.).

2. **Email: Precision Problem** — LGBM gives benign emails high scores (mean 0.43–0.53), causing massive false positives at threshold 0.40. The email features (subject_length, body_length, URL count, urgency keywords) overlap heavily between spam and legitimate emails.

3. **Windows: LGBM is blind** — Attack mean score is only 0.0285. The model learned almost nothing from Windows event training data. Windows uses only 17/60 features (Layer 3 Auth), and the available features (auth_type, status_is_fail, is_admin, EventID-based severity) don't provide enough signal.

4. **DNS: INVERTED** — LGBM gives HIGHER scores to benign DNS than attack DNS (0.4156 vs 0.0422). The model learned the wrong pattern for DNS traffic.

5. **AD Auth: Below Random** — Attack scores are LOWER than benign scores (0.0580 vs 0.0629). The model has no idea what AD Auth attacks look like.

### Why LGBM Fails on Weak Types

The training F1=0.9447 is misleading. The 18-dataset training mix is dominated by IDS and Netflow data (hundreds of thousands of events), while Windows, DNS, and SSH have far fewer training examples. The LGBM over-learns the network-layer patterns that dominate the training distribution.

---

## 3. FEATURE EXTRACTION — SPARSE BY DESIGN

### Feature Utilization per Log Type

| Log Type | Layer 1 Core | L2 Net | L3 Auth | L4 DNS | L5 Web | L6 Email | L7 Cloud | Active/60 | Zero% |
|----------|-------------|--------|---------|--------|--------|----------|----------|-----------|-------|
| IDS/Netflow | 9 | **15** | 0 | 0 | 0 | 0 | 0 | **24** | 60% |
| Windows | 9 | 0 | **8** | 0 | 0 | 0 | 0 | **17** | 72% |
| SSH/Syslog | 9 | 0 | **8** | 0 | 0 | 0 | 0 | **17** | 72% |
| AD Auth | 9 | 0 | **8** | 0 | 0 | 0 | 0 | **17** | 72% |
| DNS | 9 | 0 | 0 | **8** | 0 | 0 | 0 | **17** | 72% |
| Web | 9 | 0 | 0 | 0 | **7** | 0 | 0 | **16** | 73% |
| Email | 9 | 0 | 0 | 0 | 0 | **7** | 0 | **16** | 73% |
| CloudTrail | 9 | 0 | 0 | 0 | 0 | 0 | **6** | **15** | 75% |

### The Core Problem

The 60-feature vector is a **UNION** of all log types' features, but each type only uses its own **SLICE**. This means:
- For Windows events, 43 features are always zero → the model has 17 dimensions to work with
- For email, 44 features are always zero → only 16 dimensions
- The LGBM must distinguish attack from benign using only the active slice

**Why Network/IDS Works**: Network layer has 15 domain-specific features (byte_ratio, packet_ratio, flow_duration, tcp_flags, etc.) + 9 core = 24 features. These are highly discriminative — a DDoS has completely different byte/packet ratios than normal traffic.

**Why Auth/Windows Fails**: Auth layer has 8 features (auth_type, status_is_fail, is_admin, src_dst_match, is_remote, fail_rate, unique_targets, event_frequency). The last 3 depend on an in-memory EntityTracker for temporal aggregation, which has NO context in standalone batch inference. Effectively, only 5 static features are usable.

**Why DNS Failed**: The 8 DNS features (domain_length, entropy, subdomain_depth, etc.) were designed for DGA/exfiltration detection, but the LGBM was trained on a mix where benign DNS came from OONI (diverse, variable-length) and attack DNS was synthetic (uniform patterns). The model learned that HIGH entropy = benign OONI traffic.

---

## 4. THRESHOLD PROBLEM — ONE SIZE FITS NONE

### Optimal Threshold per Log Type (max F1)

| Log Type | Current @0.40 F1 | Optimal Threshold | Optimal F1 | Notes |
|----------|-----------------|------------------|-----------|-------|
| IDS | 0.994 | 0.40 | 0.994 | Current threshold is perfect |
| Netflow | 0.801 | 0.30–0.40 | ~0.83 | Current is close to optimal |
| Email (CEAS) | 0.803 | 0.70–0.80 | ~0.82 | Should be HIGHER to cut FPs |
| Email (Enron) | 0.560 | 0.55–0.65 | ~0.58 | Should be higher |
| KDD | 0.499 | 0.25–0.35 | ~0.55 | Should be LOWER to catch more |
| Stratus CT | 0.323 | 0.20–0.30 | ~0.40 | Should be much lower |
| SSH/Auth | 0.205 | 0.10–0.20 | ~0.25 | Way too high for this type |
| Windows | 0.012 | N/A | ~0.02 | No threshold helps — model blind |
| DNS | 0.000 | N/A | 0.00 | INVERTED — no threshold works |
| AD Auth | 0.000 | N/A | 0.00 | No separation — no threshold works |

**For email**: The global 0.40 threshold catches too many benign emails (P=0.34–0.69). Raising to 0.80+ would dramatically improve precision.

**For SSH/Auth/CloudTrail**: The 0.40 threshold is too high — most attacks score 0.10–0.25. Lowering to 0.15–0.25 would help, but at cost of more FPs.

**For Windows/DNS/AD Auth**: No threshold helps because the model can't separate attack from benign. These need fundamentally better features or model retraining.

---

## 5. VERDICT: PRIORITY RANKING OF ROOT CAUSES

```
RANK  CAUSE                           IMPACT    FIX DIFFICULTY
────────────────────────────────────────────────────────────────
 #1   LGBM training imbalance         CRITICAL  Medium (retrain)
      IDS/Netflow dominate training,
      other types are starved.
      
 #2   Feature sparsity (70-75%        HIGH      Hard (redesign)
      zeros per event)
      Limits model ceiling for all
      types except IDS/Netflow.
      
 #3   AE is dead (0.075 max contrib,  MEDIUM    Easy (fix or remove)
      saturated on all types)
      Adds noise, no signal.
      
 #4   Global thresholds               MEDIUM    Easy (config change)
      (0.40/0.90 wrong for most)
      Per-type thresholds needed.
      
 #5   Missing domain features         HIGH      Hard (new features)
      No temporal, behavioral,
      or contextual info.
```

---

## 6. RECOMMENDATIONS

### A. SHORT TERM — No Retraining Required

| Action | Impact | Effort |
|--------|--------|--------|
| **Per-log-type thresholds** | +10-15% F1 on Email, SSH, CloudTrail | Config change |
| **Kill AE or set weight to 0** | Remove noise, simplify ensemble | Config change |
| **Expand rule-based detection** | Already improved Windows F→C+, DNS F→A- | Code |
| **Lower threshold for auth types** to 0.20 | Catch more SSH/Auth attacks | Config |
| **Raise threshold for email** to 0.75 | Cut email FPs dramatically | Config |

### B. MEDIUM TERM — Retraining Required

| Action | Impact | Effort |
|--------|--------|--------|
| **Balanced per-type training sampling** | Fix LGBM blindness on weak types | Retrain |
| **Train per-type LightGBM models** (separate IDS, Auth, DNS, Email, Web, Cloud models) | Major improvement on weak types | 6 models |
| **Add more per-type features** (e.g., email header analysis, Windows process trees, DNS response codes) | Raise feature ceiling | Feature eng |
| **Fix AE zero-feature problem** — mask zero-layers before AE inference, compute MSE only on active features | Make AE actually useful | Model change |

### C. LONG TERM — Architecture Change

| Action | Impact | Effort |
|--------|--------|--------|
| **Per-type autoencoders** (one per layer group) trained only on that type's features | AE becomes useful | 7 small AEs |
| **Streaming temporal features** via EntityTracker with warm-up period | Auth detection ++  | Pipeline change |
| **Type-specific ensemble routing** — route event to type-specific model | Best accuracy | Full redesign |

---

## 7. ANSWER TO THE USER'S QUESTION

> "Does the LightGBM is accurate but the autoencoder is not performing well so that overall is bad?"

**Partially correct, but the full picture is:**

1. **The AE is indeed dead** — but it's not the main problem because its weight (0.15) means it barely affects the combined score anyway. Even a perfect AE would only add 0.075 to scores.

2. **The LightGBM is accurate ONLY for IDS/Netflow** (A+/B+) where it has abundant training data and discriminative features. For everything else, the LGBM itself is the bottleneck.

3. **Feature extraction is the deeper root cause** — with only 15–24 features per log type (and 75% zeros), neither model has enough signal for non-network log types.

> "Do we need to retrain with better feature extraction?"

**Yes — both retraining AND better features are needed for weak types.** Specifically:
- **Retraining with balanced sampling** will fix the IDS/Netflow dominance problem
- **Better features** (temporal auth patterns, richer email/web/DNS features) will raise the ceiling
- **Per-type models** would be the most impactful change

> "Find the root cause"

**Root cause #1**: LGBM training data is dominated by IDS/Netflow, causing the model to over-learn network patterns and under-learn everything else.

**Root cause #2**: 60-feature union vector where 70–75% are zeros per log type starves the model of signal for non-network types.

**Root cause #3**: AE is saturated by zero-feature reconstruction error and capped at 0.50, making it functionally invisible in the 0.85/0.15 ensemble.
