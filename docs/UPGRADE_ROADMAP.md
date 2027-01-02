# Cutos — AI-Executable Upgrade Roadmap & Real-World Engineering Spec

> **Audience:** AI coding agents and engineers executing upgrades on **Cutos**.
> **Core Rule:** **Reason before building.** Do *not* blindly implement items from this document. Every upgrade must pass its **Real-World Feasibility Gate** before a single line of production code is written.

---

## Mandatory Execution Protocol for Any AI Agent

Before implementing **any** item below, complete these 6 steps in order:

1. **Inspect current reality:** Read the referenced files in the repo. Verify what already works, what is stubbed/partial, and what has zero callers. Never duplicate existing helpers.
2. **Reason about real-world viability:** Answer explicitly:
   - *Does this solve a real production failure mode or buyer blocker — or is it demo fluff?*
   - *What breaks under real load (10k–100k EPS, multi-replica pods, flaky networks, poisoned events, malicious input)?*
   - *What are the CPU, RAM, disk, latency, and operational maintenance costs?*
   - *What external dependencies or credentials are required that cannot be mocked in CI?*
3. **Pass / Revise / Defer Gate:**
   - **PASS:** Real value, fits Cutos's architecture (`ClickHouse + Redpanda + Go + LanceDB + Python agents + Next.js`), testable locally or in CI → **implement**.
   - **REVISE:** Good goal, flawed naive design → simplify to the smallest version that actually holds up in production → **implement revised design**.
   - **DEFER / BLOCK:** Requires paid third-party accounts, kernel privileges, or legal decisions not available yet → document the exact blocker and **stop**.
   - **NEEDS DEPLOYMENT (skip live step, keep working):** If a feature or test requires a live cluster, cloud Secret Manager, external staging host, or live broker that is not available locally, **do not stall the session**. Record it clearly in this file (and the relevant phase doc) as **`NEEDS DEPLOYMENT` — not implemented / not verified live**, skip only the live-deployment step, and **continue building and verifying everything that can be done locally in code and CI**.
4. **Implement end-to-end (no orphan modules):** Wire new code into real callers, routes, manifests, and tests. *An unwired helper file does not count as shipped.*
5. **Verify honestly:** Run real tests, validators, builds, and edge-case checks. Explicitly report what could *not* be verified locally.
6. **Commit as the repository owner & update this roadmap:**
   - Verify Git author and committer identity **before** committing:
     ```bash
     git config user.name  # must be: RAM NIKHIL REDDY
     git config user.email # must be: 151955802+Nikkilreddy01@users.noreply.github.com
     ```
     If either differs, pass `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, and `GIT_COMMITTER_EMAIL` explicitly on the commit command (never commit with a local hostname fallback email).
   - Keep commits focused and scoped (no summary/wrap-up filler commits, no unrequested pushes).
   - **After each development commit**, record the item, commit SHA, verification result, and any remaining blockers in the **Progress Log** below (and in the relevant phase doc such as `docs/PHASE_0.md`).

---

## Claim Boundary: Local Testing vs. Production Scale

**Local single-node testing cannot validate production scale claims.** Any agent or contributor documenting test results must keep these two buckets strictly separate:

- **What local tests prove:** single-node functional correctness and component integration (e.g., an end-to-end flow passing against a local service).
- **What local tests do *not* prove (mark `NEEDS DEPLOYMENT`):** production scale, high availability, multi-node failover, autoscaling under sustained load, or multi-tenant isolation.
- **Rule for docs & marketing:** Never extrapolate a single-laptop burst run into a production EPS or HA claim. Only publish scale numbers after a sustained soak test (including mid-stream node failure) on a real multi-node staging cluster — and always include exact hardware, event size, and test duration next to the number.

---

## Progress Log

| Date | Item(s) | Commit | Status & Verification |
|---|---|---|---|
| 2027-01-02 | Phase 0 (`0.4`, `0.7`) | `c4e0914` | Credential cleanup across 43 files and script reorganization (`scripts/{ops,ml,security,bench}/`); retired legacy sources under `archive/`. |
| 2027-01-02 | Phase 0 (`0.3`, `0.5` partial) | `ea804ee` | Vector ingress tracing through Go consumer, ClickHouse additive DDL, signed agent verdicts, and `agents/models.sha256` checksum verification. |
| 2027-01-02 | Phase 0 (`0.1`, `0.2`) | `ef3914d` | Handler-level dashboard RBAC (`auditor`/`analyst`/`admin`) and atomic Redis token-bucket/cache sharing. |
| 2027-01-02 | Phase 0 (`0.6`) | `3aead1b` | Helm settings wiring, Kustomize/Helm/Vector/ClickHouse/Redis CI validation, and `docs/PHASE_0.md`. |
| 2027-01-02 | CI fix (`0.6`) | `7faefab` | Updated Vector image tag to published `0.42.0-distroless-libc`; GitHub Actions run `53194353254` passed **6/6 green**. |
| 2027-01-02 | 0.5 LFS | `b455ed1` | All 22 model binaries match their prior Git blobs and SHA-256 manifest. Local git lfs fsck passed. Remote upload, clean clone and old refs remain open. |
| 2027-01-02 | 0.3 / 7 | `2f75f0b` | Go tests and four Python pipeline, case review and schema tests passed. Opt-in Verifier review checks the trigger row and active exceptions. Probability calibration remains open. |
| 2027-01-02 | 10 Offline verification | `929cd78` | Mutation, truncation, reordering and duplicate padding tests passed. External anchoring and a unified audit ledger remain open. |
| 2027-01-02 | 0.3 / 12 / 13 | `fe07728` | Native local run scored 10,004/10,004 and cited 4/4 escalations in 3.07 s, then 7.84 s with Hunter paused for 7 s. Chrome export verified offline. Compose config validated. Container startup and distributed tests NEEDS DEPLOYMENT. |
| 2027-01-02 | 4 Sigma | `504e780` | 20 rules validated, six compiler, backtest and validation tests passed. Native Hunter matched the new SSH selection. Legacy templates, temporal aggregation and curated dataset benchmarks remain open. |
| 2027-01-02 | 12 Kafka recovery | `68efa87` | Reproduced missed escalation on shutdown, added a drain regression test and retried with Hunter restarted mid-burst. All 10,004 traces scored and all four escalations cited in 4.41 s on one machine. HA NEEDS DEPLOYMENT. |
| 2027-01-02 | 7 / 12 deduplication | `fa93aad` | Native replay passed after replacing the 64-bucket message hash and bounding both caches at 50,000 entries. |
| 2027-01-02 | 11 OIDC | `f697082` | Local HTTPS provider and Redis suites passed, Helm lint and OIDC profile rendered. Deployed IdP integration and data-plane tenant isolation NEEDS DEPLOYMENT. |
| 2027-01-02 | 1 / 8 Hybrid search and analyst queries | `9dc7a9f` | TypeScript and production build passed. Local ClickHouse tests checked candidate matching, fallback and read-only plans with simulated vector responses. Live LanceDB and immutable incident snapshots remain open. |
| 2027-01-02 | 9 Demo rollback | `469e041` | Flask and SQLite tests passed for token enforcement, expiry, renewal and cross-worker reads. Health probes emit expiry audit records. The demo database is container-local. |
| 2027-01-02 | 9 Response controls | `1c6fd99` | Production dashboard API suite passed including one-use approval across Redis replicas, self-approval, altered target duration, rejection and preview. UI type checks passed. Production adapters remain unavailable. |
| 2027-01-02 | 8 Feature replay and export | `ad7237b` | v8 ONNX test checked score deltas. Chrome exercised login, search, preview, feature replay and Markdown export against the native pipeline. Multi-event rescoring remains open. |
| 2027-01-02 | 2 / 3 / 5 JSONL connectors | `7a1afef` | All eleven synthetic export formats reached native Kafka, ClickHouse and Triage. Tests cover failed delivery, file truncation and partial records. Provider APIs, privileged capture and live deployments remain open. |
| 2027-01-02 | 6 STIX | `6465cf8` | Nine tests passed. Local HTTP and ClickHouse verified an isolated feed failure, one insert and HTTP 304 on restart. Provider-specific pagination, campaign matching and yield scoring remain open. |
| 2027-01-02 | 2 / 4 / 6 / 12 Operations | `d4daa4f` | Embedded ClickHouse verified drift, labeled IP matches and distinct rule counts. Native broker preview, apply and retry produced one corrected raw log. Cost uses estimated message bytes. Automatic demotion, retention changes and downstream replay remain disabled. |
| 2027-01-02 | 4 / 10 Compliance | `d0c4147` | A combined test run exposed a stale rule count and missing inline ATT&CK tags. All 49 Python tests passed after adding the SSH rule to the SOC 2 mapping check. Local Go tests, vet, secret patterns, LFS integrity and configuration validators passed. |
| 2027-01-02 | 13 Startup | `354ab65` | Compose config passed. Native Kafka assignments, Chrome walkthrough and offline export passed. Individual rows revealed duplicate Hunter completions for a high-severity hit. Cold container startup NEEDS DEPLOYMENT. |
| 2027-01-02 | 0.3 / 7 / 13 Investigation linkage | `ab25c5b` | Reproduced five completions for four alerts and mismatched investigation IDs. One signed result per case and bounded source retries passed native replay, Chrome, offline export, Go and Python tests. Four matching IDs and event citations after 10,004 scores. Historical rows unchanged. |
| 2027-01-02 | 13 Dashboard browser coverage | `adf6068` | Built a clean archive of the committed dashboard. TypeScript, all 11 dashboard API tests and Chrome passed with a fresh investigation from the viewer. CI-only Compose overlay and shell syntax validated. Hosted container job unverified. |
| 2027-01-02 | 2 Offline schema review | `3db4d3d` | Three tests passed, including an isolated materialized view insert. Vector 0.42 executed all three proposed projections and withheld unknown fields on changed input. Only fixed numeric counters qualify. No deployment or DDL is performed by the CLI. |
| Open | Phase 0 (`0.5` history) | — | **Blocked / NEEDS DEPLOYMENT:** requires live credential rotation, confirmed LFS remote capacity/permissions, and explicit owner approval before any Git history rewrite. |
| Open | Live staging & load tests | — | **NEEDS DEPLOYMENT (skipped for now):** local Kafka and ClickHouse passed a bounded burst and Hunter pause test. No authorized Kubernetes staging target, distributed ClickHouse or Redpanda deployment is available. See [Phase 0](PHASE_0.md) for scope and measurements. |

---

## Phase 0 — Non-Negotiable Foundation Fixes *(Do Before New Features)*

Competitors win trust here before anyone evaluates fancy AI features. No feature in Phases 1–3 should be marketed as production-ready until Phase 0 passes.

| # | Status | Upgrade | Exact Files / Scope | Real-World Gate (Ask Before Coding) | Done Criteria |
|---|---|---|---|---|---|
| **0.1** | ✅ Implemented (`ef3914d`, CI green) | **Wire shared multi-replica state (Redis / Valkey)** | `dashboard/src/lib/state-store.ts`, `dashboard/src/lib/cache.ts`, `dashboard/src/lib/rate-limit.ts`, `charts/cutos/` | Does `RestRedisStateStore` add unacceptable per-request latency? Should `cache.ts` keep an L1 in-memory TTL + L2 Redis fallback? What happens if Redis is temporarily down (fail-open vs. fail-closed)? | Atomic Lua token-bucket/cache sharing verified with real Redis 7 in CI (`53194353254`). *Live cluster rollout: `NEEDS DEPLOYMENT`.* |
| **0.2** | ✅ Implemented (`ef3914d`, CI green) | **Enforce auth + RBAC on *every* mutating & sensitive API route** | `dashboard/src/lib/auth.ts`, all routes under `dashboard/src/app/api/**` | Which routes *must* stay unauthenticated (`/api/health`, `/api/auth`)? Could enforcing auth break the dashboard SSR/login flow? | Handler-level signed sessions (`auditor`/`analyst`/`admin`), `cutos_session` cookie + `clif_session` fallback, CI suite green. |
| **0.3** | ✅ Implemented (`ea804ee`, CI green) | **Propagate W3C `traceparent` across the *real* pipeline** | `agents/verifier/trace_context.py`, `vector/vector.yaml`, `consumer-go/`, `agents/triage/`, `agents/hunter/`, `agents/verifier/` | Does adding a Kafka header + ClickHouse column hurt Go consumer throughput or break older rows? | Vector ingress trace, Go consumer/agent forwarding, additive ClickHouse DDL + `ingest_to_verdict` view verified in CI. *Native Kafka latency measured locally. Distributed broker checks remain `NEEDS DEPLOYMENT`.* |
| **0.4** | ✅ Implemented (`c4e0914`, CI green) | **Eliminate legacy naming drift (`clif` / `Chrontinal`)** | `k8s/`, `docker-compose.gcp-full.yml`, `clickhouse/`, `consumer-go/`, `dashboard/`, `monitoring/alert_rules.yml` | Will renaming services/DBs/cookies break running volumes or cross-service DNS? Rename safely with migration notes/aliases, never half-done. | Display names, `CUTOS_AUTH_*` env vars, and `cutos_*` Prometheus rule groups updated; persisted/wire identifiers preserved for compatibility. |
| **0.5** | 🟡 Partial (`ea804ee`, `b455ed1`) — **Pending: `NEEDS DEPLOYMENT`** | **Scrub historical secrets & move model binaries out of Git** | Historical `.env*` commits, `agents/triage_v6/models/eif_v1.0.0.pkl` (87.4 MB) | Are any historical passwords/keys (`CLIF_HMAC_KEY`, ClickHouse, MinIO, Grafana, Redpanda) still live? **Rotate first**, rewrite history only with explicit user approval. | **Done:** working-tree credential cleanup (43 files), `agents/models.sha256` (22 checksums), local LFS conversion & `git lfs fsck`. **Pending (`NEEDS DEPLOYMENT`):** live credential rotation, LFS remote upload/clean clone, and approved Git history rewrite. |
| **0.6** | ✅ Implemented (`3aead1b`, `7faefab`, CI 6/6 green) | **Validate Helm & K8s manifests in CI** | `.github/workflows/ci.yml`, `charts/cutos/`, `k8s/` | Does `helm template` actually render cleanly for `tenant.enabled=true`, `keda.enabled=true`, and `existingSecret` set? | `helm lint`/`template`, Kustomize overlays, and Vector `0.42.0-distroless-libc` transform test all pass in CI (`53194353254`). |
| **0.7** | ✅ Implemented (`c4e0914`, CI green) | **Consolidate duplicate/legacy services** | `consumer/` vs `consumer-go/`, `agents/triage_v6/` vs `agents/triage/`, 91 loose files under `scripts/` | Confirm nothing in compose/K8s/docs still depends on Python `consumer/` or `triage_v6/` before archiving or deleting. | Retired sources moved to `archive/`; 99 scripts organized under `scripts/{ops,ml,security,bench}/`; Kustomize aligned to `consumer-go` & `agents/triage`. *Live consumer cutover: `NEEDS DEPLOYMENT`.* |

### Pending Summary

**Phase 0 remains open.** Treat the historical credentials as exposed. Rotation and revocation at the owning services, remote LFS upload and a clean clone, and distributed rollout tests are **NEEDS DEPLOYMENT**. Removing secrets and large blobs from old Git revisions is **BLOCKED** until rotation is verified and the owner explicitly approves rewriting shared history. Keep repository visibility unchanged. The [deployment checklist and local measurements](PHASE_0.md) cover these steps.

**Phase 1 has partial implementations across all 13 areas.** This table separates local results from remaining engineering. The feature specifications below describe targets. Earlier CI results cover their named commits only.

| Area | Available locally | Work still open |
|---|---|---|
| 1 · Search | ClickHouse text search, filtered vector candidates and text fallback | Live LanceDB integration, index performance measurements and immutable snapshots with model and rule versions |
| 2 · Ingestion | Eleven JSONL mappings with acknowledged checkpoints, bounded schema proposals and host/tactic drift reports | Provider API cursors and quotas, full event-ID drift, reviewed deployment of each schema |
| 3 · Endpoint | Tetragon and Sysmon process export ingestion with arguments excluded | Authenticated endpoints, privileged sensor installation and triggered 60-second recording |
| 4 · Detection | Structured Sigma subset, ClickHouse compilation, backtests and rule noise reporting. The 20 rules include 19 legacy rules. | Legacy conversion, temporal sequences, licensed rule curation and labeled precision/recall benchmarks |
| 5 · Network | Zeek, Suricata and VPC IPv4 flows with supplied JA4 family values | IPv6, computed fingerprints and authorized, capped packet capture with expiry and evidence anchoring |
| 6 · Intelligence | Scheduled STIX bundles, durable conditional requests, retry and labeled IP matches | Paginated provider feeds, behavioral campaign correlation and calibrated yield scores |
| 7 · Investigation | Signed investigation linkage, independent source citations, exception checks and explicit missing evidence | Feedback-driven model evaluation, calibrated decisions and bounded debate for ambiguous cases |
| 8 · Analyst tools | One-input model perturbations, cited Markdown reports and fixed read-only query plans | Multi-event rescoring, full SHAP attribution and immutable replay |
| 9 · Response | Impact checks, preview by default, two-person decisions and expiring SecureBank leases | Asset inventory, production adapters, durable rollback audit and failure recovery across hosts |
| 10 · Integrity | Offline Merkle verification against a separately saved digest and rule-to-control reporting | Unified audit records, external timestamp or locked storage, continuous control drift alerts |
| 11 · Identity | OIDC with PKCE, MFA and role mapping for a configured tenant | Real provider onboarding, SAML, SCIM, tenant isolation across storage and brokers, break-glass access and KMS erasure |
| 12 · Operations | Source estimates, storage statistics, raw-log DLQ preview/replay and local process recovery | Per-rule compute costs, adaptive retention, multi-node failures, autoscaling and sustained soak |
| 13 · Playground | [Native replay, screenshot and video](../demo/playground/README.md), browser tests, Go tests and Compose profile | Docker/Redpanda cold start and memory measurements, hosted workflow and browser approval/denial coverage |

**NEEDS DEPLOYMENT** applies to live provider, endpoint, container and cluster checks above. Production scale, HA and shared tenant isolation remain unverified. The offline profiler and response preview do not apply changes.

---

## Phase 1 — Department-by-Department Upgrades (Surpassing Incumbents)

Each row names the **current market leader**, explains **what it excels at**, and defines a **bigger, sharper Cutos upgrade** that leverages `ClickHouse + Redpanda + Go + LanceDB + Multi-Agent AI + Merkle proofs`.

### 1. Storage & Query Engine
- **Benchmark:** *Cutos* already beats Wazuh/Elastic/OpenSearch/Graylog/Security Onion on **columnar cost/speed per GB** (ClickHouse vs. JVM). *Elastic Security* still wins on **mature inverted full-text search & query UX**.
- **Beyond-Existing Upgrade — Hybrid Search + Time-Travel Replay:**
  1. Combine ClickHouse **inverted/bloom text indexes** (fast substring/phrase search) + **LanceDB semantic vector search** (fuzzy behavioral queries) + **columnar SQL** behind one unified query router (`dashboard/src/app/api/events/search/`).
  2. Add **point-in-time incident snapshot replay**: freeze the exact rows, model versions, and rule versions active during an incident into an immutable MinIO/S3 parquet bundle so investigations stay reproducible months later.
- **Real-World Feasibility Gate:**
  - *Check:* ClickHouse text/ngram indexes increase disk usage and insert cost. Benchmark insert throughput and disk overhead at 10k+ EPS before enabling globally; enable only on high-value columns (`message`, `command_line`, `dns_query`, `url`).
  - *Check:* Vector search over billions of raw events doesn't scale linearly — embed **triaged/high-signal events & alert clusters**, not raw noise.

### 2. Log Ingestion & Connectors
- **Benchmark:** *Wazuh & Graylog* excel at turnkey syslog/GELF/beats, decoders, and live SaaS/cloud collectors.
- **Beyond-Existing Upgrade — Zero-Config Schema-Learning Ingestor + Silent-Source Drift:**
  1. Replace metadata-only `connectors/catalog.json` with **working, tested collectors** (starting with AWS CloudTrail, K8s Audit, GitHub Audit, Okta, Entra ID, Google Workspace, VPC Flow Logs).
  2. Build an **auto-schema profiler** for unknown JSON/CSV/syslog streams: infer types, detect & mask/hash **PII fields before ClickHouse**, auto-generate a Vector VRL transform + ClickHouse materialized view proposal (with human approval before applying).
  3. Build **silent-source & event-category drift detection**: alert not only when a host stops sending logs, but when a healthy host *silently drops a specific event ID* (e.g., Windows `4688` process creation or SSH auth logs) — a classic attacker evasion / broken-pipeline signal.
- **Real-World Feasibility Gate:**
  - *Check:* Auto-generating ClickHouse tables directly from untrusted log keys risks column explosion (cardinality DoS). Cap dynamic schema changes, store rare fields in a typed `Map(String, String)` or JSON column, and require approval for DDL changes.
  - *Check:* Use real cursor/checkpoint persistence so connector restarts never drop or endlessly replay logs.

### 3. Endpoint & Telemetry Agent
- **Benchmark:** *Wazuh* leads free OSS SIEMs with a battle-tested cross-platform endpoint agent (FIM, SCA, vuln scan, active response).
- **Beyond-Existing Upgrade — eBPF + Ephemeral Forensic Flight Recorder:**
  1. Ship a lightweight Linux **eBPF telemetry collector** (process exec, network connect, file open, privilege change) and Windows Sysmon/ETW forwarder (`sysmon/`).
  2. Add a **local 60-second ring buffer** on the endpoint: normally ship compact metadata; when Triage flags a host above threshold, **pull and flush the full high-detail ring buffer** (full command trees, sockets, DNS, file events) retroactively.
- **Real-World Feasibility Gate:**
  - *Check:* Writing/maintaining a custom cross-platform kernel agent from scratch is multi-year work. **Real-world recommendation:** wrap/integrate proven OSS sensors (**Tetragon / Falco** on Linux, **Sysmon + Vector** on Windows, **osquery** cross-platform) instead of inventing a kernel driver from zero, and implement the **triggered ring-buffer flush** in userspace first.

### 4. Detection Rules & Content Engine
- **Benchmark:** *Elastic Security (1,000+)* & *OpenSearch Security Analytics (2,000+ community Sigma)* dominate rule breadth and sequence detection (EQL).
- **Beyond-Existing Upgrade — Self-Testing "Time-Machine" Detection Engine:**
  1. Build a **real Sigma-to-ClickHouse AST compiler** (supporting selections, filters, wildcards, regex, `1 of`/`all of`, aggregations, and EQL-style temporal sequences) — replace the current `detection.keywords` + hardcoded SQL shortcut in `agents/hunter/sigma/`.
  2. Import and validate **200–500+ curated, high-signal community Sigma rules** mapped cleanly to real ClickHouse fields — **stop claiming "14/14 coverage" from 19 generic rules**.
  3. **Automated CI Breach Lab:** Run rules against real attack datasets (e.g., Splunk Attack Data / Atomic Red Team logs) in CI and publish actual **precision, recall, and false-positive rate per rule**.
  4. **Rule Noise Score & Auto-Mute Guard:** Track alerts/day and analyst FP rate per rule; automatically draft a tuning suggestion when a rule spikes 5× above baseline after a software deploy.
- **Real-World Feasibility Gate:**
  - *Check:* Blindly importing 2,000 Sigma rules causes massive false positives and slow ClickHouse scans. Filter strictly to rules supported by actual ingested log sources, compile into batched/materialized queries, and gate every rule through `backtest_sigma.py` before enabling in production.

### 5. Network & Packet Security
- **Benchmark:** *Security Onion* leads with integrated Zeek + Suricata + full PCAP forensics.
- **Beyond-Existing Upgrade — Triggered PCAP + Encrypted-Flow Fingerprinting:**
  1. Ingest **Zeek + Suricata** JSON events natively plus **JA4 / JA4S / JA4T** TLS/SSH fingerprints to catch malware/C2 inside encrypted traffic without breaking TLS.
  2. Add a **ring-buffer PCAP slice trigger**: only persist packet captures for IPs/sessions tied to high-severity alerts, hash each PCAP slice, and anchor its hash straight into `merkle-service/`.
- **Real-World Feasibility Gate:**
  - *Check:* Full-line-rate PCAP storage bankrupts disk fast. Verify ring-buffer disk caps, automatic FIFO expiry, and privacy/legal opt-in (default OFF) before shipping.

### 6. Threat Intelligence
- **Benchmark:** *OpenSearch / Commercial TIPs* handle STIX/TAXII feed sync and IOC matching.
- **Beyond-Existing Upgrade — Campaign-Graph Intel & Feed Yield Scoring:**
  1. Upgrade `scripts/poll_stix_feed.py` into a **fault-tolerant scheduled service** with cursor state, retry/backoff, TTL pruning, and multi-feed support (TAXII 2.1, MISP, OTX, abuse.ch).
  2. Fuse static IOCs with **LanceDB behavioral embeddings** to flag *rotated infrastructure* (new IP/domain, identical JA4 fingerprint + beacon cadence + attack sequence).
  3. Score every threat feed automatically by **real historical hit rate & true-positive yield** inside *this* deployment — auto-demote noisy feeds.
- **Real-World Feasibility Gate:**
  - *Check:* Unbounded `ioc_cache` joins kill ClickHouse performance. Use ClickHouse `Dictionary` or bounded TTL `ReplacingMergeTree` tables for sub-millisecond lookups.

### 7. AI Investigation & Triage *(Core Cutos Differentiator)*
- **Benchmark:** *Dropzone AI / Elastic AI Assistant* offer LLM alert summaries and chat; none of the 5 free OSS SIEMs ship a full built-in autonomous multi-agent pipeline.
- **Beyond-Existing Upgrade — Adversarial "Red vs. Blue" Verdict Court:**
  1. Formalize `agents/hunter` vs. `agents/verifier` into a **structured adversarial protocol**:
     - **Hunter (Prosecutor):** Builds attack hypothesis, timeline, and MITRE mapping with mandatory ClickHouse row citations.
     - **Verifier (Defense):** Actively queries for **exculpatory evidence** (planned deploy windows, admin SSH bastions, CI runners, known scanners, 30-day host baseline).
     - **Calibrated Judge:** Outputs a verdict (`TRUE_POSITIVE`, `BENIGN_EXPECTED`, `INCONCLUSIVE`), calibrated probability, **exact counter-evidence**, and **missing telemetry needed to be certain**.
  2. Add **prompt-injection defense** on all raw log fields passed to any LLM (treat log payloads as untrusted data — never concatenate raw messages into system instructions).
  3. Close the feedback loop: analyst `TP / FP` clicks persist to training data and trigger `DriftDetector` (`agents/hunter/monitoring/drift_math.py`) evaluation + candidate model shadow tests.
- **Real-World Feasibility Gate:**
  - *Check:* LLM calls on every alert are too slow and expensive at scale. Run deterministic ML/Sigma/ClickHouse checks first; invoke LLM debate **only** for escalated ambiguous incidents (e.g., top 1–5% of alerts), with hard token/latency budgets and offline fallback.

### 8. Explainability & Analyst UX
- **Benchmark:** *Elastic Security* leads on polished investigation UX, timelines, and visual graphs.
- **Beyond-Existing Upgrade — Counterfactual Incident Studio:**
  1. Upgrade `dashboard/src/app/investigations/[id]/` and `explainability/` to show **SHAP drivers + counterfactual tests** (*"Remove event X or change `dst_port` → score drops from `0.94` to `0.21`"*).
  2. One-click **executive attack-chain storyboard** export (PDF/Markdown) with cited evidence rows, timeline, Merkle proof hash, and recommended containment steps.
  3. **Natural-language query workbench** backed by `chat-guardrails.ts` showing the exact sanitized ClickHouse SQL run, row count, and execution time alongside every answer.
- **Real-World Feasibility Gate:**
  - *Check:* Never let an LLM fabricate forensic conclusions without displaying raw evidence rows. If a citation query returns 0 rows, mark the claim `unverified`.

### 9. Response & SOAR
- **Benchmark:** *Wazuh Active Response* (host actions) and *Tines / Torq* (flexible visual automation).
- **Beyond-Existing Upgrade — Blast-Radius-Simulated Containment with Timed Auto-Rollback:**
  1. Before executing `block_ip` / `block_user` / host-isolation in `dashboard/src/lib/soar.ts`, run a **blast-radius check** against asset tags, recent benign traffic volume, and critical service allowlists (e.g., block action warns if target IP serves 40% of healthy HTTP traffic or is a gateway/DNS/CI server).
  2. Enforce **tiered approvals**: low-risk actions auto-run; critical/high-blast-radius targets require **dual-analyst approval**.
  3. Add **timed lease / auto-rollback** (`quarantine for 2h`, auto-reverts unless renewed) with full execution/rollback records in `audit.ts`.
  4. Replace demo `SECUREBANK_URL` coupling with a **pluggable adapter interface** (firewall webhooks, AWS Security Groups/WAF, Cloudflare, Okta/Entra revoke sessions, EDR isolate).
- **Real-World Feasibility Gate:**
  - *Check:* Autonomous blocking with bad allowlists causes self-inflicted outages (far worse than a missed alert). Default every connector to **dry-run**, ship hardwired anti-lockout allowlists (RFC1918 gateways, DNS, monitoring, Cutos itself), and verify rollback before enabling auto-contain.

### 10. Forensic Integrity & Compliance
- **Benchmark:** *Graylog Archiving* and enterprise compliance packs.
- **Beyond-Existing Upgrade — Zero-Trust Cryptographic SIEM Ledger:**
  1. Extend `merkle-service/` to anchor **raw log batches, rule edits, AI verdicts, analyst views, and SOAR actions** (unifying `audit.ts` with `merkle-service`).
  2. Support **external tamper-proof anchoring** (S3 Object Lock WORM bucket and/or RFC 3161 timestamp authority).
  3. Ship a **self-verifying offline auditor bundle** (`verify_chain_of_custody.py`) so external auditors can independently verify an incident export with zero access to Cutos.
  4. Add **continuous compliance drift alerts** (notify when a monitored control loses telemetry or a rule goes disabled — not just quarterly static PDFs).
- **Real-World Feasibility Gate:**
  - *Check:* Hashing every single raw log synchronously in Node/Python becomes a bottleneck. Batch-hash asynchronously on the Go consumer / Merkle daemon every N seconds or M events.

### 11. Auth, RBAC & Multi-Tenancy
- **Benchmark:** *Elastic Spaces* & *OpenSearch Security* (mature OIDC/SAML/LDAP + tenant separation).
- **Beyond-Existing Upgrade — Identity-Native Tenancy + Crypto-Shred GDPR:**
  1. Add **OIDC / SAML 2.0 / SSO** (Okta, Entra ID, Google Workspace) + MFA + SCIM group-to-role mapping (`admin`, `analyst`, `auditor`, `read_only`).
  2. Enforce `tenant_id` end-to-end across Vector tags → Redpanda headers/topics → `consumer-go` → ClickHouse row policies (`clickhouse/tenant_isolation.sql`) → LanceDB namespaces → dashboard API routes.
  3. **Per-tenant encryption keys (DEK/KEK):** Store sensitive PII columns encrypted with a tenant-specific key so **GDPR erasure = instant crypto-shredding** instead of expensive ClickHouse `ALTER TABLE ... DELETE` mutations.
  4. **Just-in-time break-glass access** with ticket ID + expiry + mandatory audit trail for MSSP engineers entering customer tenants.
- **Real-World Feasibility Gate:**
  - *Check:* `ALTER DELETE` on billion-row ClickHouse MergeTree tables is slow and I/O-heavy — crypto-shredding solves that cleanly, *but* requires KMS integration (Vault / AWS KMS / GCP KMS) and careful key rotation tests. Build full `tenant_id` isolation + OIDC first.

### 12. Scale, HA & Cost Control
- **Benchmark:** *ClickHouse* (lean analytics), *Graylog* (simple ops), *Elastic Cloud* (mature ILM/scaling).
- **Beyond-Existing Upgrade — Cost-Aware Adaptive Retention Scheduler:**
  1. Built-in **cost-per-source & cost-per-rule meter** using ClickHouse system tables (`system.parts`, `system.query_log`) showing GB/day, compression ratio, storage cost, and **alerts produced per GB** (*e.g., "source X costs \$900/mo and produced 0 true positives in 90 days"*).
  2. Automated **noise-field pruning suggestions** and **tiered hot → warm → cold MinIO/S3 TTL policies** validated on real data.
  3. Production HA topology: **3-node ClickHouse Keeper**, multi-node Vector/MinIO/Verifier/XAI, **KEDA Redpanda lag autoscaling**, **DLQ replay CLI** (re-ingest fixed poison messages from `redpanda/dlq_topics.json`), and continuous **`tcpblaster` soak tests** verifying zero memory leaks and lag recovery.
- **Real-World Feasibility Gate:**
  - *Check:* Don't claim EPS numbers without reproducible load-test scripts, exact hardware specs, event sizes, and failure-injection results (kill a ClickHouse/Redpanda/agent node mid-stream).

### 13. Live Demo, Ecosystem & Community Adoption
- **Benchmark:** *Wazuh & Security Onion* dominate adoption via frictionless installs and instant proof.
- **Beyond-Existing Upgrade — "5-Minute Live Breach" Playground:**
  1. One command (`docker compose -f docker-compose.playground.yml up`) launches a **lean single-node Cutos stack** + a **safe adversary replay simulator** (SSH brute force → privilege escalation → lateral movement → DNS exfil).
  2. Within 90 seconds, a first-time visitor opens the browser and watches **real logs flow → Triage score → Hunter attack graph → Verifier verdict → SHAP explanation → Merkle proof → SOAR dry-run** live on their own machine.
  3. Capture a clean **30–45 second GIF/video** and high-res screenshots from that playground for `README.md`, Show HN, and docs.
  4. Add **Playwright E2E tests** (login, search, investigation, SOAR approval/denial, compliance export) and **Go unit tests** for `consumer-go/`.
- **Real-World Feasibility Gate:**
  - *Check:* If the playground takes >16 GB RAM or >5 minutes to start on a laptop, adoption dies. Profile and trim optional heavy containers (e.g., 1 ClickHouse + 1 Redpanda + mock/lightweight models) specifically for the playground profile.

---

## Recommended Implementation Order (Highest Impact First)

1. **Foundation (`Phase 0`):** Shared Redis state (`0.1`), full API auth/RBAC (`0.2`), Helm/Kustomize CI validation (`0.6`), historical secret rotation/scrub & model artifact hygiene (`0.5`), legacy cleanup (`0.4`, `0.7`), real `trace_id` propagation (`0.3`).
2. **Adoption Multiplier (`#13`):** 5-Minute Live Breach Playground + real screenshots/GIF + Playwright/Go tests.
3. **Core Detection Credibility (`#4`):** Real Sigma-to-ClickHouse AST compiler + 200+ curated rules + Atomic Red Team / Attack Data CI benchmark with real precision/recall.
4. **Signature AI Differentiator (`#7`, `#8`):** Adversarial Hunter vs. Verifier Debate (with exculpatory checks + prompt-injection defense) + Counterfactual Incident Studio.
5. **Enterprise Deal-Breakers (`#9`, `#10`, `#11`, `#2`):** Blast-radius SOAR + pluggable connectors (beyond SecureBank), Merkle-anchored unified audit ledger + offline verifier, OIDC/SAML SSO + full `tenant_id` isolation, real cloud/SaaS collectors.
6. **Deep Moats (`#1`, `#5`, `#6`, `#12`, `#3`):** Hybrid ClickHouse+LanceDB query router + snapshot replay, JA4 + triggered PCAP, feed-yield-scored threat intel, cost-per-source adaptive retention + DLQ replay, eBPF/Tetragon triggered flight recorder.

---

## Explicit Anti-Goals (Do *Not* Waste Time On)

- Do **not** add more standalone helper scripts that nothing imports or runs.
- Do **not** inflate badges/claims (e.g., claiming full ATT&CK coverage from ~1 rule per tactic).
- Do **not** write a custom OS kernel driver from scratch when Tetragon/Falco/Sysmon/osquery exist.
- Do **not** skip load/failure testing and claim "production-ready" or "enterprise-scale."
- Do **not** blindly run LLMs on raw high-volume log streams or unsanitized untrusted inputs.
