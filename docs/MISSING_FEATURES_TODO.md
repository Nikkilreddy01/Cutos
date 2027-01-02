# Cutos — Missing Features (`❌ None`) Implementation TODO

> **Source:** All **67 `❌` rows** extracted directly from the 10 comparison tables in [WAZA_TODO.md](WAZA_TODO.md) (baseline: `phase-1` @ `30b7061`).
> **Scope rule:** `🟡` (partial) rows are intentionally excluded here and tracked separately for later.
> **Branch rule:** **Do not commit directly to `master`.** Create and work on a separate branch (e.g., `git checkout -b phase-2-missing-features` from latest `master`), keep commits scoped, and do **not** merge or force-push `master` without explicit approval.
> **Execution rule:** Follow [UPGRADE_ROADMAP.md](UPGRADE_ROADMAP.md) — reason before coding, wire end-to-end with tests (no orphan stubs), mark live-infra/external-credential steps **`NEEDS DEPLOYMENT`**, commit as `RAM NIKHIL REDDY <151955802+Nikkilreddy01@users.noreply.github.com>`, and update this checklist after each commit.

---

## Mode Legend
- **`BUILD`** — Implement natively in Cutos (fits ClickHouse / Redpanda / Go / Python / Next.js)
- **`INTEGRATE`** — Plug in proven OSS sensors/tools instead of reinventing from scratch
- **`NEEDS DEPLOYMENT`** — Requires live cloud/IdP/KMS/cluster/endpoint privileges not available locally
- **`DEFER`** — Out of scope / non-code / multi-year rewrite (do not build now)

---

## 1. Endpoint Agent & Host Telemetry *(18 missing)*

- [ ] **Native cross-platform endpoint agent** (Linux, Windows, macOS, Solaris, AIX, HP-UX) — `INTEGRATE` (use Wazuh agent / osquery / Fleet / Tetragon instead of writing a kernel daemon)
- [ ] **Agentless monitoring** (SSH/WinRM polling network devices/servers) — `INTEGRATE` / `NEEDS DEPLOYMENT`
- [ ] **Central remote agent config push** (`agent.conf` groups) — `INTEGRATE` (via Fleet/Wazuh API)
- [ ] **Remote one-click agent upgrade from manager/UI** — `INTEGRATE` (via Fleet/Wazuh API)
- [ ] **Agent enrollment auth keys / mTLS registration** (`authd`) — `INTEGRATE` / `NEEDS DEPLOYMENT`
- [ ] **Agent labels** (metadata tags per endpoint/group) — `BUILD` (host metadata table + UI tags)
- [ ] **Agent health / keepalive / disconnected-agent alerts** — `BUILD` (extend `control_drift.py` to per-host heartbeat alerts)
- [ ] **File Integrity Monitoring (FIM / `syscheck`)** — real-time hash, perms, owner — `INTEGRATE` (osquery/Wazuh/auditd JSON parser + UI)
- [ ] **FIM before/after file content diff** (`report_changes`) — `INTEGRATE`
- [ ] **FIM Windows Registry key & value monitoring** — `INTEGRATE` (Sysmon/osquery/Wazuh events)
- [ ] **FIM "who-data"** (Linux auditd / Windows SACL user attribution) — `INTEGRATE`
- [ ] **System Inventory** (`syscollector`: OS, CPU, RAM, packages, ports, processes, hotfixes) — `INTEGRATE` (osquery/Fleet snapshot ingestion + host inventory page)
- [ ] **Vulnerability Detection** (continuous CVE matching vs NVD/OSV/vendor feeds) — `INTEGRATE` (Trivy / OSV / NVD feed matcher against ingested inventory)
- [ ] **Security Configuration Assessment (SCA / CIS Benchmark checks)** — `INTEGRATE` (osquery CIS packs / OpenSCAP JSON import + UI)
- [ ] **Rootkit / hidden-process / hidden-port / trojan check** (`rootcheck`) — `INTEGRATE`
- [ ] **YARA malware-scanning integration** — `INTEGRATE` (ingest YARA scan JSON alerts + rule-hit view)
- [ ] **ClamAV / malware log modules & decoders** — `INTEGRATE` (Vector parser + alert mapping)
- [ ] **Custom periodic command output monitoring** (`command` / `full_command`) — `INTEGRATE` (osquery scheduled queries)

---

## 2. Log Ingestion, Parsing & Connectors *(7 missing)*

- [ ] **Syslog forwarding output** (send alerts/logs to upstream SIEM) — `BUILD` (Vector syslog sink config + UI toggle)
- [ ] **Decoders UI** (separate from Rules UI, inspect/edit parsers in browser) — `BUILD` (view/test Vector VRL & field mappings + sample log tester)
- [ ] **Active AWS CloudTrail / S3 / GuardDuty / WAF / CloudWatch puller** — `BUILD` / `NEEDS DEPLOYMENT` (reusable cursor-based puller + AWS creds)
- [ ] **Active Azure / Entra ID / M365 / Graph API puller** — `BUILD` / `NEEDS DEPLOYMENT`
- [ ] **Active GCP Pub/Sub / Audit log puller** — `BUILD` / `NEEDS DEPLOYMENT`
- [ ] **Active GitHub / Office 365 / Docker / VirusTotal API integrations** — `BUILD` / `NEEDS DEPLOYMENT`
- [ ] **GUI log-source / connector onboarding wizard** — `BUILD` (step-by-step UI backed by `connectors/catalog.json` + connection/sample test)

---

## 3. Storage, Streaming & Query Engine *(6 missing)*

- [ ] **Saved searches & reusable query templates** — `BUILD` (persisted per-user/team queries on `/search`)
- [ ] **Dev Tools API console** (raw read-only query runner inside UI) — `BUILD` (ClickHouse SQL + API tester guarded by `chat-guardrails.ts` + RBAC)
- [ ] **Index Pattern & shard-allocation management UI** — `BUILD` *(ClickHouse equivalent: Table / Partition / Merge / Disk view)*
- [ ] **Log rotation / compression config UI** — `BUILD` (display/edit TTL & codec settings safely)
- [ ] **Per-stream independent retention & selective day restore** — `BUILD` / `NEEDS DEPLOYMENT` (ClickHouse TTL policy per stream + MinIO/S3 day-restore job)
- [ ] **Master / worker cluster node sync** (manager config/ruleset sync) — `DEFER` (use Kubernetes/Helm + GitOps instead of custom sync daemon)

---

## 4. Detection Rules & Rule Operations *(8 missing)*

- [ ] **CDB hot-reloaded lookup lists** (IPs, users, hashes, domains) — `BUILD` (ClickHouse Dictionaries / reloadable reference tables)
- [ ] **CDB list editor UI in browser** — `BUILD` (CRUD UI with validation, RBAC, and audit logs)
- [ ] **Local rule overrides** (preserve tuning across upgrades) — `BUILD` (separate override table/layer merged over upstream packs)
- [ ] **Weekly / periodic upstream ruleset pack updates without losing overrides** — `BUILD` (versioned pack installer, diff preview, SHA-256 verification, rollback via `ruleset_digest`)
- [ ] **Web UI to browse, edit, enable/disable, and tune rules** (`/rules`) — `BUILD` (filter by tactic/severity/noise, edit overrides, manage exceptions)
- [ ] **Central config editor/validator UI** (`ossec.conf` equivalent) — `BUILD` (safe validated YAML/JSON viewer & validator for Cutos runtime configs)
- [ ] **Paste-a-log rule test sandbox** (`wazuh-logtest`) — `BUILD` (API + UI running `compiler.py` against pasted JSON log)
- [ ] **Noise-score tracking & auto-mute PR suggestions** — `BUILD` (alerts/day + FP-rate tracker per rule, auto-generated tuning diff)

---

## 5. AI, Machine Learning & Investigation *(2 missing)*

- [ ] **Generative LLM tool-calling investigator** (optional Ollama/vLLM or API) — `BUILD` (Tier-3 bounded read-only tool loop with prompt-injection fencing, OFF by default)
- [ ] **Rolling UEBA / entity risk score** — `BUILD` (ClickHouse windowed risk aggregation per user/host with warmup gate)

---

## 6. Threat Intelligence & Enrichment *(3 missing)*

- [ ] **Built-in VirusTotal active lookup integration** — `BUILD` / `NEEDS DEPLOYMENT` (cached lookup adapter + rate limiter + API key env)
- [ ] **Built-in AbuseIPDB / Maltiverse / Shuffle integrations** — `BUILD` / `NEEDS DEPLOYMENT`
- [ ] **Feed true-positive yield auto-scoring** — `BUILD` (score each feed by verified historical hits vs FPs)

---

## 7. Forensic Integrity & Compliance *(2 missing)*

- [ ] **Searchable Audit Log Viewer UI** — `BUILD` (persist `audit.ts` events to ClickHouse + searchable `/audit` page)
- [ ] **Scheduled automated report delivery** (email / Slack) — `BUILD` (cron/worker generating PDF/CSV reports + delivery via notification adapters)

---

## 8. Response, SOAR & Alerting *(7 missing)*

- [ ] **Active Response scripts executed directly on endpoints** (kill process, block firewall, disable user, quarantine file) — `INTEGRATE` (via Wazuh/Fleet/EDR adapter)
- [ ] **Real firewall / AWS SG / Cloudflare / Okta / EDR response adapters** — `BUILD` / `NEEDS DEPLOYMENT` (pluggable adapter interface behind dry-run default)
- [ ] **Dual-analyst approval workflow & timed auto-rollback lease** — `BUILD` (persistent approval records with distinct actor IDs + expiry job)
- [ ] **Alert routing matrix** (*severity / tenant → channel*) + quiet hours — `BUILD` (configurable routing rules + UI)
- [ ] **Email (SMTP) alert delivery** — `BUILD` (SMTP adapter inside `notifications.ts` with test-send button)
- [ ] **Failed-webhook retry queue / outbound DLQ viewer** — `BUILD` (persist failed deliveries + retry/inspect UI)
- [ ] **Collaborative Case Management** (assignees, comments, SLAs, status, snooze, bulk triage) — `BUILD` (full `/cases` workflow with audit trail)

---

## 9. Security, Auth, Multi-Tenancy & Admin UI *(8 missing)*

- [ ] **Multi-user management UI** (create/edit/delete users & role mappings) — `BUILD` (DB-backed user/role store + admin UI)
- [ ] **Role-mapping rules UI** (external IdP groups → SIEM roles) — `BUILD`
- [ ] **API RBAC policy tester in UI** — `BUILD` (simulate role + endpoint → `allowed`/`denied` with reason)
- [ ] **SSO / SAML 2.0 / OIDC / LDAP / Active Directory** — `BUILD` / `NEEDS DEPLOYMENT` (OIDC callback + claim mapping; live IdP test requires tenant creds)
- [ ] **Scoped API keys / token management UI with expiry** — `BUILD` (hashed keys, scopes, expiry, revoke button, audit log)
- [ ] **Document-level / field-level security (DLS/FLS)** — `BUILD` (ClickHouse row policies + column masking per role)
- [ ] **Crypto-shred per-tenant GDPR encryption keys (KMS)** — `BUILD` / `NEEDS DEPLOYMENT` (envelope encryption adapter; live KMS test needs cloud KMS/Vault)
- [ ] **Historical `.env*` secrets scrubbed from public Git history** — `NEEDS DEPLOYMENT` (rotate all live creds first + explicit owner approval before rewrite)

---

## 10. UI, Demos, DevOps & Analyst Utilities *(6 missing)*

- [ ] **Visual dashboard builder** (drag-and-drop custom charts/widgets) — `BUILD` (saved widget grid backed by allowlisted ClickHouse queries)
- [ ] **Built-in payload decoder** (`CyberChef`-lite: Base64, hex, URL, PS `-enc`, JWT) — `BUILD` (client-side utility drawer inside investigations)
- [ ] **Admin CLI toolset** (`cutosctl` equivalent to `wazuh-control` / `manage_agents`) — `BUILD` (unified CLI wrapping health, rules, backtest, DLQ, backup, compliance, sizing)
- [ ] **Versioned, automated DB migration runner** — `BUILD` (tracked migration table, idempotent runner, rollback notes)
- [ ] **Turnkey OVA / ISO / AMI / one-line installer** (`cutos-install.sh`) — `BUILD` / `NEEDS DEPLOYMENT` (start with single-script Docker Compose installer; OVA/AMI later)
- [ ] **Active community, docs site, enterprise support SLA, 100k+ deployments** — `DEFER` (organic growth, docs site, support offering — not a single coding task)

---

## Extra Missing Features Found *(Not Listed in `WAZA_TODO.md` Tables)*

These 15 real-world production/competitive gaps were **not** among the 67 `❌` rows above, and should also be tracked:

1. [ ] **Alert / Case Merge & Duplicate Linking UI** — manually attach related alerts into one existing case (`BUILD`)
2. [ ] **Shift Handoff Notes & High-Risk Watchlist** — pinned hosts/users + end-of-shift summary view (`BUILD`)
3. [ ] **Maintenance Window / Planned Downtime Scheduler** — time-bound suppression by host/tag/rule (`BUILD`)
4. [ ] **Per-User Notification Preferences** — personal channel/severity/quiet-hours settings (`BUILD`)
5. [ ] **Command Palette (`Cmd+K`) & Keyboard Triage Shortcuts** — fast analyst navigation & `j/k` triage (`BUILD`)
6. [ ] **Search Results Export (CSV / JSON / NDJSON)** — row-capped, RBAC-checked, and audit-logged (`BUILD`)
7. [ ] **Backup & Restore Status UI + Restore-Drill Tracker** — show last backup time, size, and last verified restore (`BUILD`)
8. [ ] **PII Redaction / Data-Masking Policy UI** — configurable field/regex masking before storage or display (`BUILD`)
9. [ ] **Cryptographic Rule-Pack Signature Verification** (Cosign / Ed25519) — reject unsigned weekly rule packs (`BUILD`)
10. [ ] **In-App Version / Upgrade Available Banner** — notify admins of new tagged releases (`BUILD`)
11. [ ] **Live Host Interrogation (osquery / Fleet API)** — query live host files/ports/processes inside investigation drawer *(from Security Onion)* (`INTEGRATE`)
12. [ ] **Suricata IDS + Zeek Protocol Metadata + File Hashes + JA4 Fingerprinting** — native parsers & views *(from Security Onion)* (`INTEGRATE`)
13. [ ] **Per-Tenant Usage & Cost Metering UI** — GB/day, EPS, retention cost per tenant for MSSPs (`BUILD`)
14. [ ] **Air-Gapped Offline Bundle Installer** — packaged images, rules, GeoIP, and CVE DBs for isolated networks (`BUILD` / `NEEDS DEPLOYMENT`)
15. [ ] **i18n / Accessibility (WCAG) Baseline** — keyboard focus, contrast, ARIA checks, and localized UI strings (`BUILD`)
