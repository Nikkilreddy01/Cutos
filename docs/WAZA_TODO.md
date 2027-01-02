# Cutos vs. Wazuh — Exhaustive Feature Comparison & Gap TODO

> **Baseline compared:** Cutos `phase-1` (`30b7061`) vs. Wazuh 4.x.
> **Legend:** `✅` Full / mature · `🟡` Partial / basic / CLI-only / needs deployment · `❌` Not present

---

## 1. Endpoint Agent & Host Telemetry

| Feature | Cutos | Wazuh |
|---|---|---|
| Native cross-platform endpoint agent (Linux, Windows, macOS, Solaris, AIX, HP-UX) | ❌ None | ✅ Native daemon |
| Windows Sysmon install/status/uninstall PowerShell scripts | ✅ `sysmon/*.ps1` + XML | 🟡 Manual / external config |
| Agentless monitoring (SSH/WinRM polling network devices/servers) | ❌ None | ✅ Built in |
| Central remote agent config push (`agent.conf` groups) | ❌ None | ✅ Built in |
| Remote one-click agent upgrade from manager/UI | ❌ None | ✅ Built in |
| Agent enrollment auth keys / mTLS registration (`authd`) | ❌ None | ✅ Built in |
| Agent labels (metadata tags per endpoint/group) | ❌ None | ✅ Built in |
| Agent health / keepalive / disconnected-agent alerts | ❌ None | ✅ Built in |
| Agent local anti-flooding queue / leaky bucket buffer | 🟡 Vector disk buffer only | ✅ Native per-agent |
| File Integrity Monitoring (FIM / `syscheck`) — real-time hash, perms, owner | ❌ None | ✅ Built in |
| FIM before/after file content diff (`report_changes`) | ❌ None | ✅ Built in |
| FIM Windows Registry key & value monitoring | ❌ None | ✅ Built in |
| FIM "who-data" (Linux auditd / Windows SACL user attribution) | ❌ None | ✅ Built in |
| System Inventory (`syscollector`: OS, CPU, RAM, packages, ports, processes, hotfixes) | ❌ None | ✅ Built in |
| Vulnerability Detection (continuous CVE matching vs NVD/OSV/vendor feeds) | ❌ None | ✅ Built in |
| Security Configuration Assessment (SCA / CIS Benchmark checks) | ❌ None | ✅ Built in |
| Rootkit / hidden-process / hidden-port / trojan check (`rootcheck`) | ❌ None | ✅ Built in |
| YARA malware-scanning integration | ❌ None | ✅ Built in (via active response / custom) |
| ClamAV / malware log modules & decoders | ❌ None | ✅ Built in |
| OpenSCAP / Docker / Kubernetes host-level listener modules | 🟡 K8s audit JSON only | ✅ Built in |
| Custom periodic command output monitoring (`command` / `full_command`) | ❌ None | ✅ Built in |
| Userspace triggered ring-buffer flight recorder (flush on alert) | 🟡 `scripts/ops/flight_recorder.py` | ❌ None |

---

## 2. Log Ingestion, Parsing & Connectors

| Feature | Cutos | Wazuh |
|---|---|---|
| Syslog ingestion (RFC 3164 / 5424, TCP/UDP) | ✅ Vector | ✅ Built in |
| Syslog forwarding output (send alerts/logs to upstream SIEM) | ❌ None | ✅ Built in |
| JSON / CEF / HTTP log ingestion | ✅ Vector | ✅ Built in |
| Windows Event Log / EventChannel collection | 🟡 Via Vector + Sysmon | ✅ Native agent |
| Multi-line log decoding | 🟡 Vector VRL | ✅ Built in |
| Built-in pre-configured decoders (100s of vendors/apps) | 🟡 ~10 log types in Vector | ✅ Hundreds out of box |
| Decoders UI (separate from Rules UI, inspect/edit decoders in browser) | ❌ None | ✅ Built in |
| Active AWS CloudTrail / S3 / GuardDuty / WAF / CloudWatch puller | ❌ Catalog JSON only | ✅ Native wodle |
| Active Azure / Entra ID / M365 / Graph API puller | ❌ Catalog JSON only | ✅ Native wodle |
| Active GCP Pub/Sub / Audit log puller | ❌ Catalog JSON only | ✅ Native wodle |
| Active GitHub / Office 365 / Docker / VirusTotal API integrations | ❌ Catalog JSON only | ✅ Native integrations |
| Bounded audit-export file importer with broker-ACK checkpointing | ✅ `collect_exports.py` | 🟡 Log file collector |
| Schema proposal generator for unknown JSON logs | 🟡 `schema_proposal.py` (CLI) | ❌ None |
| Silent-source / missing-control-category drift monitor | 🟡 `control_drift.py` (CLI) | 🟡 Keepalive only (not per-event-ID) |
| Edge `trace_id` + ingress clock stamping at trust boundary | ✅ Vector (`phase-0`) | ❌ None |
| Dead-letter queue (DLQ) topic specs + repair/replay CLI | 🟡 JSON spec + repair script | ❌ None |
| GUI log-source / connector onboarding wizard | ❌ None | 🟡 Partial (wizard hints) |

---

## 3. Storage, Streaming & Query Engine

| Feature | Cutos | Wazuh |
|---|---|---|
| Columnar analytics DB (ClickHouse — low RAM, high compression) | ✅ ClickHouse | ❌ OpenSearch (JVM-heavy) |
| Distributed streaming message bus (Redpanda / Kafka) | ✅ Redpanda | ❌ Custom queue / Filebeat |
| High-speed Go Kafka→DB consumer | ✅ `consumer-go` | ❌ Logstash/Filebeat |
| Vector / semantic similarity search (`LanceDB`) | ✅ `lancedb-service` + API | ❌ None |
| Hybrid search (ClickHouse text + optional LanceDB related incidents + graceful fallback) | ✅ Fixed in `phase-1` | ❌ Keyword/Lucene only |
| Full-text inverted-index search across messy unstructured logs | 🟡 Partial (ClickHouse scans) | ✅ OpenSearch/Lucene |
| DQL / OpenSearch Dashboards query bar with autocomplete | 🟡 Basic search + SQL | ✅ Full DQL |
| Saved searches & reusable query templates | ❌ None | ✅ Built in |
| Dev Tools API console (raw query runner inside UI) | ❌ None | ✅ Built in |
| Index Pattern & shard-allocation management UI | ❌ None | ✅ Built in |
| Hot / warm / cold storage tiering policy | 🟡 `storage_policy.xml` (local disks) | ✅ ISM / S3 snapshots |
| Log rotation / compression config UI | ❌ None | ✅ Built in |
| Real-time live event stream tail (`/api/events/stream`) | ✅ Built in | 🟡 Polling / refresh |
| Per-stream independent retention & selective day restore | ❌ Template/backup script only | ✅ OpenSearch ISM |
| ClickHouse backup & auditable GDPR delete-plan scripts | 🟡 CLI (`backup_clickhouse.py`, `gdpr_purge.py`) | 🟡 Index snapshots/delete |
| Multi-node HA Raft/Keeper manifest + KEDA lag autoscaling | 🟡 Manifests (untested live) | ✅ Clustered OpenSearch/manager |
| Master / worker cluster node sync (manager config/ruleset sync) | ❌ None | ✅ Built in |
| Cluster sizing estimator (`EPS → disk/nodes/RAM`) | ✅ `sizing_estimator.py` | 🟡 Docs table only |

---

## 4. Detection Rules & Rule Operations

| Feature | Cutos | Wazuh |
|---|---|---|
| Prebuilt detection rule count | 🟡 **20** rules | ✅ **Thousands** of rules |
| Sigma-style bounded selection compiler → parameterized ClickHouse SQL | ✅ `compiler.py` (`phase-1`) | ❌ XML rules only (external converter) |
| Composite / frequency / timeframe / parent-child rule chaining (`if_matched_sid`, `same_source_ip`) | 🟡 Partial (Hunter correlation) | ✅ Mature XML engine |
| CDB hot-reloaded lookup lists (IPs, users, hashes, domains) | ❌ None | ✅ Built in |
| CDB list editor UI in browser | ❌ None | ✅ Built in |
| Local rule overrides (preserve tuning across upgrades) | ❌ None | ✅ `local_rules.xml` |
| Weekly/periodic upstream ruleset pack updates without losing overrides | ❌ None | ✅ Built in (package/ruleset) |
| Web UI to browse, edit, enable/disable, and tune rules (`/rules`) | ❌ None (read-only report API) | ✅ Management → Rules UI |
| Central config XML editor/validator UI (`ossec.conf` equivalent) | ❌ None | ✅ Built in |
| Paste-a-log rule test sandbox (`wazuh-logtest`) | ❌ None | ✅ Built in (CLI + UI) |
| Rule backtesting CLI against labeled JSONL (precision/recall) | ✅ `backtest_sigma.py` | ❌ None |
| Rule validation CLI (unique IDs, severity, tags, SQL checks) | ✅ `validate_sigma_rules.py` | ✅ `wazuh-analysisd -t` |
| Active `ruleset_digest` stamped on every incident row | ✅ Built in (`phase-1`) | ❌ None |
| Live MITRE ATT&CK coverage API & CLI | ✅ `mitre_coverage.py` + API | ✅ Built-in MITRE dashboard |
| Interactive ATT&CK Navigator matrix with technique detail UI | 🟡 Basic coverage view | ✅ Full interactive matrix |
| Noise-score tracking & auto-mute PR suggestions | ❌ None | ❌ None |

---

## 5. AI, Machine Learning & Investigation

| Feature | Cutos | Wazuh |
|---|---|---|
| Local supervised ML classifier (`LightGBM v8` ONNX, 60 features) | ✅ Built in (`agents/triage`) | ❌ None |
| Local unsupervised anomaly detector (`Autoencoder v8` ONNX) | ✅ Built in (`agents/triage`) | ❌ None |
| Optional CatBoost second-stage scorer (`Hunter`) | 🟡 Optional / fallback heuristic | ❌ None |
| Model drift monitoring (PSI, symmetric KL divergence, anchor shift) | ✅ `drift_detector.py` + `drift_math.py` | ❌ None |
| Model SHA-256 integrity verification before load | ✅ `agents/models.sha256` (`phase-0`) | N/A |
| Model explainability APIs (`boundary`, `drift`, `fairness`, `freshness`, `interactions`, `radar`, `leaderboard`, `classify`) | ✅ Built in (`/api/ai/*`) | ❌ None |
| Feature perturbation / counterfactual bars in UI | ✅ Incident Replay UI | ❌ None |
| Autonomous multi-stage pipeline (Triage → Hunter → Verifier) | ✅ Verified single-node | ❌ None |
| Attack graph / entity relationship builder | ✅ `attack-graph` page + Hunter | ❌ None |
| Campaign detector & temporal correlator | ✅ Built in (`agents/hunter`) | 🟡 Basic rule correlation |
| Statistical Process Control (SPC) anomaly tracker | ✅ `spc_engine.py` | ❌ None |
| Independent Verifier (HMAC check, trigger-row verification, IOC join, timeline, FP check) | ✅ Built in (`agents/verifier`) | ❌ None |
| Typed allowlist exceptions (`deployment`, `bastion`, `ci_runner`, `scanner`) | ✅ Built in (`phase-1`) | 🟡 Via rule `<if_sid>`/CDB |
| Optional 30-day host baseline check during case review | ✅ Built in (`phase-1`) | ❌ None |
| Explicit `Missing evidence` flags on verdicts | ✅ Built in (`phase-1`) | ❌ None |
| Read-only query-plan analyst chat (with SQL guardrails & row caps) | 🟡 Deterministic templates (`chat-guardrails.ts`) | ❌ None |
| Generative LLM tool-calling investigator (Ollama/vLLM or API) | ❌ None | ❌ None |
| Rolling UEBA / entity risk score | ❌ None | ❌ None |

---

## 6. Threat Intelligence & Enrichment

| Feature | Cutos | Wazuh |
|---|---|---|
| STIX 2.1 bundle parser (IPv4/IPv6, domain, URL, MD5/SHA1/SHA256) | ✅ `stix_feed.py` | ❌ None |
| Scheduled STIX/TAXII HTTP poller with retry/cap/ETag + systemd units | ✅ `poll_stix_feed.py` + `systemd/` | ❌ None |
| Built-in VirusTotal active lookup integration | ❌ None | ✅ Built in |
| Built-in AbuseIPDB / Maltiverse / Shuffle integrations | ❌ None | ✅ Built in |
| GeoIP / ASN automatic enrichment on IP fields | 🟡 Basic/partial | ✅ Built in (GeoIP DB) |
| Threat-intel dashboard page (`/threat-intel`) | ✅ Built in | 🟡 Via rules/alerts |
| Feed true-positive yield auto-scoring | ❌ None | ❌ None |

---

## 7. Forensic Integrity & Compliance

| Feature | Cutos | Wazuh |
|---|---|---|
| Cryptographic SHA-256 Merkle tree evidence chain (`merkle-service`) | ✅ Built in | ❌ None |
| Offline-verifiable JSON & Parquet evidence export against saved root | ✅ Built in (`phase-1`) | ❌ None |
| Mutation / truncation / reordering / duplicate-padding tamper tests | ✅ `test_offline_export.py` | ❌ None |
| External RFC 3161 timestamping / verified S3 Object Lock WORM | 🟡 Mock-tested only (`NEEDS DEPLOYMENT`) | ❌ None |
| SHA-256 hash-chained structured audit logs (`audit.ts`) | ✅ Written to stdout | 🟡 Standard manager logs |
| Searchable Audit Log Viewer UI | ❌ None | 🟡 Via OpenSearch logs |
| Compliance control mapping (SOC 2, ISO 27001, PCI-DSS, NIST 800-53) | ✅ CLI + `GET /api/compliance` | ✅ Built-in UI dashboards |
| Additional compliance modules (GDPR, HIPAA, TSC, GPG13) | 🟡 GDPR purge script only | ✅ Full UI dashboards |
| Reports history & ML/Sigma report APIs (`/api/reports/{history,ml,sigma}`) | ✅ Built in | 🟡 Basic report list |
| One-click downloadable PDF compliance/executive reports | 🟡 HTML/report download route | ✅ Scheduled PDF reports |
| Scheduled automated report delivery (email/Slack) | ❌ None | ✅ Built in |

---

## 8. Response, SOAR & Alerting

| Feature | Cutos | Wazuh |
|---|---|---|
| Active Response scripts executed directly on endpoints (kill process, block firewall, disable user, quarantine file) | ❌ None | ✅ Built in (cross-platform) |
| Built-in SOAR playbook definitions (dry-run default, rollback map, approval flag) | ✅ `soar.ts` + API | ❌ External (Shuffle/TheHive) |
| Centralized fail-closed anti-lockout target checks | ✅ Built in (`phase-1`) | 🟡 Whitelist config |
| Demo containment endpoints (`/api/block-ip`, `/api/block-user`) | 🟡 SecureBank demo target only | N/A |
| Real firewall / AWS SG / Cloudflare / Okta / EDR response adapters | ❌ None | 🟡 Via custom scripts / Shuffle |
| Dual-analyst approval workflow & timed auto-rollback lease | ❌ None | ❌ None |
| Outbound Slack / Teams / PagerDuty / Jira payload adapters + API | ✅ Built in (RBAC + dry-run) | ✅ Built in + email/Shuffle |
| Alert routing matrix (*severity/tenant → channel*) + quiet hours | ❌ None | 🟡 Email/integration level filters |
| Email (SMTP) alert delivery | ❌ None | ✅ Built in |
| Failed-webhook retry queue / outbound DLQ viewer | ❌ None | ❌ None |
| Collaborative Case Management (assignees, comments, SLAs, status, snooze, bulk triage) | ❌ None | ❌ External (TheHive/Iris) |

---

## 9. Security, Auth, Multi-Tenancy & Admin UI

| Feature | Cutos | Wazuh |
|---|---|---|
| Handler-level signed sessions + RBAC (`auditor`, `analyst`, `admin`) | ✅ `phase-0` (single local user) | ✅ Multi-user RBAC |
| Fail-closed production auth secrets + constant-time verification | ✅ `phase-0` | ✅ Built in |
| Multi-user management UI (create/edit/delete users & role mappings) | ❌ None | ✅ Full Security UI |
| Role-mapping rules UI (external IdP groups → SIEM roles) | ❌ None | ✅ Built in |
| API RBAC policy tester in UI | ❌ None | ✅ Built in |
| SSO / SAML 2.0 / OIDC / LDAP / Active Directory | ❌ None | ✅ Built in |
| Scoped API keys / token management UI with expiry | ❌ None | ✅ JWT API + role policies |
| Shared multi-replica Redis/Valkey rate limiting & cache | ✅ `phase-0` (CI verified on Redis 7) | ✅ OpenSearch cluster |
| Document-level / field-level security (DLS/FLS) | ❌ None | ✅ Built in |
| Multi-tenant namespace Helm isolation | 🟡 Chart + SQL template (not live) | ✅ Native RBAC/multi-tenant |
| Crypto-shred per-tenant GDPR encryption keys (KMS) | ❌ None | ❌ None |
| `SECURITY.md` + tracked-file secret scanner + Gitleaks + Trivy CI | ✅ Built in | ✅ Mature security process |
| Historical `.env*` secrets scrubbed from public Git history | ❌ Open (`0.5` `NEEDS DEPLOYMENT`) | ✅ Clean |

---

## 10. UI, Demos, DevOps & Analyst Utilities

| Feature | Cutos | Wazuh |
|---|---|---|
| Dashboard pages | 19 Next.js pages (AI, XAI, attack graph, CoC, evidence, replay, etc.) | Mature OpenSearch Dashboards |
| Visual dashboard builder (drag-and-drop custom charts/widgets) | ❌ None | ✅ Built in |
| Light / dark theme toggle & full white-label branding (logos/colors) | 🟡 Partial theme support | ✅ Built in |
| Interactive local **Incident Replay Playground** (synthetic breach + offline export) | ✅ `phase-1` (`7/7` CI green) | 🟡 Demo scripts only |
| Vulnerable demo app (`demo/securebank`) + load blaster (`tools/tcpblaster`, `tools/benchmark-trigger`) | ✅ Built in | ❌ None |
| ML & EPS benchmark script suite (`scripts/bench/*`, 14 scripts) | ✅ Built in | 🟡 Docs only |
| Built-in payload decoder (`CyberChef`-lite: Base64, hex, URL, PS `-enc`, JWT) | ❌ None | ❌ None |
| Admin CLI toolset (`wazuh-control`, `manage_agents`, `agent_control` equivalent) | ❌ None | ✅ Built in |
| In-app health / lag / DLQ / rule-pack / model-version / backup admin page | 🟡 `/system` + `/api/health` (partial) | ✅ Full cluster/status UI |
| Prometheus alert rules + Grafana dashboard | ✅ `monitoring/` | 🟡 Community exporters |
| W3C `traceparent` propagation helpers & Go/Python/Vector tests | ✅ `phase-0` | ❌ None |
| Automated CI (Python 47 tests, Playwright, Redis 7, Go, Helm, Kustomize, Vector, Playground) | ✅ **7/7 green** on `phase-1` | ✅ Mature multi-OS CI |
| Grouped Dependabot config + `nightly-security.yml` | ✅ Built in | ✅ Mature automation |
| Release workflow with Syft CycloneDX SBOM + keyless Cosign signing (`release.yml`) | ✅ Built in (untested on tag) | ✅ Signed release packages |
| Kustomize dev/prod overlays + PDB + NetworkPolicy + `values.schema.json` + GCP 2-node compose | ✅ Built in | ✅ Mature Helm/K8s/OVA |
| Versioned, automated DB migration runner | ❌ Manual SQL (`trace_migration.sql`) | ✅ Built-in upgrades |
| Turnkey OVA / ISO / AMI / one-line installer (`wazuh-install.sh`) | ❌ None (Compose/K8s/Helm) | ✅ All of them |
| Active community, docs site, enterprise support SLA, 100k+ deployments | ❌ None | ✅ Massive |

---

## Additional Wazuh Features (Previously Missed — Now Tracked Above)

- **Decoders UI** (separate from Rules UI)
- **CDB list editor UI**
- **`ossec.conf` XML editor / validator UI**
- **Dev Tools API console**
- **Index Pattern & shard-allocation UI**
- **YARA integration**
- **ClamAV / malware log modules**
- **Agent labels**
- **Master / worker cluster node sync**
- **Syslog forwarding output**
- **API RBAC policy tester**
- **Role-mapping rules UI**
- **CLI toolset (`wazuh-control`, `manage_agents`, `agent_control`)**
- **Log rotation / compression config UI**
- **Light/dark theme + full white-label branding**

---

## Additional Cutos Features (Previously Missed — Now Tracked Above)

- `tools/tcpblaster` + `tools/benchmark-trigger`
- `demo/securebank` vulnerable demo app
- `scripts/bench/*` (14 benchmark scripts)
- `/api/ai/leaderboard`, `/api/ai/classify`, `/api/reports/history`, `/api/reports/ml`
- Grouped Dependabot config + `nightly-security.yml`
- `release.yml` (Syft SBOM + Cosign keyless signing)
- Kustomize dev/prod overlays + PDB + NetworkPolicy + `values.schema.json` + GCP 2-node split compose

---

## Prioritized TODO Checklist (Build vs. Integrate vs. Skip)

### Build Natively (High-Impact Day-2 Gaps)
- [ ] **`/rules` Management UI** — browse, search, enable/disable, severity override, noise score
- [ ] **Weekly / Signed Rule Pack Updater** — separate upstream pack from local overrides, diff, rollback via `ruleset_digest`
- [ ] **Rule Test Sandbox (`logtest`)** — paste sample JSON log → run `compiler.py` → see matching rule & hits
- [ ] **CDB / Lookup Lists UI** — hot-reloaded asset/VIP/CIDR/allowlist tables (ClickHouse Dictionaries)
- [ ] **Collaborative Case Management** — assignees, status, comments, SLA timer, snooze, bulk triage
- [ ] **Role-mapping & Multi-user Admin UI + API Keys UI** (with scoped tokens & expiry)
- [ ] **Searchable Audit Log Viewer UI** (persist `audit.ts` events to ClickHouse)
- [ ] **Alert Routing Matrix + SMTP Email + Failed-Webhook DLQ Viewer**
- [ ] **Saved Searches + Scheduled PDF/CSV Reports**
- [ ] **Built-in Payload Decoder** (Base64, hex, URL, PowerShell `-enc`, JWT)
- [ ] **Admin System Page Expansion** — active rule-pack version, model version, lag, DLQ replay, backup status
- [ ] **Versioned ClickHouse Migration Runner** (replace manual SQL)
- [ ] **API RBAC Policy Tester + Log Retention/Compression Config UI**
- [ ] **Unified Light/Dark Theme + White-Label Branding Config**

### Integrate Proven OSS (Do Not Rebuild From Scratch)
- [ ] **Wazuh Agent / osquery / Fleet** → FIM, registry, who-data, `syscollector`, CVE matching, CIS/SCA benchmarks, agent labels, remote fleet upgrades
- [ ] **YARA / ClamAV** → ingest malware scan JSON results via Vector
- [ ] **Suricata / Zeek** → wire-level IDS signatures & protocol metadata
- [ ] **Active Cloud/SaaS Pullers** → AWS CloudTrail/GuardDuty, Azure/Entra/M365, GCP Audit, GitHub Audit, VirusTotal/AbuseIPDB

### Defer / Keep Out of Scope
- [ ] Custom cross-platform kernel endpoint daemon / AV
- [ ] Full raw XML `ossec.conf` / OpenSearch shard-allocation clones (use ClickHouse-native equivalents instead)
- [ ] Master/worker custom manager sync (Kubernetes/Helm handles control-plane scaling instead)
