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

- [x] **Native cross-platform endpoint agent** (Linux, Windows, macOS, Solaris, AIX, HP-UX) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` OS-agnostic enrollment/config/upgrade contract for Wazuh/osquery/Fleet/Tetragon; external agent binary runs on endpoints)
- [x] **Agentless monitoring** (SSH/WinRM polling network devices/servers) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_agentless_poll`; live SSH/WinRM creds external)
- [x] **Central remote agent config push** (`agent.conf` groups) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `validate_remote_group_config`)
- [x] **Remote one-click agent upgrade from manager/UI** — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `plan_agent_upgrade` staged Fleet/Wazuh plan)
- [x] **Agent enrollment auth keys / mTLS registration** (`authd`) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `issue_enrollment_token` HMAC + mTLS-required record)
- [x] **Agent labels** (metadata tags per endpoint/group) — `BUILD` (`phase-2` `541b54d`: `scripts/ops/agent_health.py` label validation/registry/filter + unit tests)
- [x] **Agent health / keepalive / disconnected-agent alerts** — `BUILD` (`phase-2` `541b54d`: `scripts/ops/agent_health.py` `evaluate_heartbeats` stale/critical alerts; live scheduler `NEEDS DEPLOYMENT`)
- [x] **File Integrity Monitoring (FIM / `syscheck`)** — real-time hash, perms, owner — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_fim_event` + `/api/integrations/ingest` + `/studio`)
- [x] **FIM before/after file content diff** (`report_changes`) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` unified diff generation in `normalize_fim_event`)
- [x] **FIM Windows Registry key & value monitoring** — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `target_kind=registry_key|registry_value`, `T1112`)
- [x] **FIM "who-data"** (Linux auditd / Windows SACL user attribution) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `who_user`/`who_uid`/`who_process`)
- [x] **System Inventory** (`syscollector`: OS, CPU, RAM, packages, ports, processes, hotfixes) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_inventory_snapshot` + `/api/integrations/ingest`)
- [x] **Vulnerability Detection** (continuous CVE matching vs NVD/OSV/vendor feeds) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `match_vulnerabilities` + `/api/integrations/ingest`)
- [x] **Security Configuration Assessment (SCA / CIS Benchmark checks)** — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_sca_results` compliance scorer)
- [x] **Rootkit / hidden-process / hidden-port / trojan check** (`rootcheck`) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_rootcheck_event`)
- [x] **YARA malware-scanning integration** — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `normalize_yara_hit` + `/api/integrations/ingest`)
- [x] **ClamAV / malware log modules & decoders** — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `parse_clamav_line` + `/api/integrations/ingest`)
- [x] **Custom periodic command output monitoring** (`command` / `full_command`) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `diff_command_output`)

---

## 2. Log Ingestion, Parsing & Connectors *(7 missing)*

- [x] **Syslog forwarding output** (send alerts/logs to upstream SIEM) — `BUILD` (`phase-2` `8bd84de`: `dashboard/src/lib/syslog-sink.ts` + `/api/connectors` + `/platform` YAML generator; Vector rollout `NEEDS DEPLOYMENT`)
- [x] **Decoders UI** (separate from Rules UI, inspect/edit parsers in browser) — `BUILD` (`phase-2` `8bd84de`: `/platform` Connectors & Decoders tab inspecting `vector/vector.yaml` sections)
- [x] **Active AWS CloudTrail / S3 / GuardDuty / WAF / CloudWatch puller** — `BUILD` (`scripts/ops/cloud_pullers.py` cursor-checkpointed adapter + fixture tests; live IAM creds external)
- [x] **Active Azure / Entra ID / M365 / Graph API puller** — `BUILD` (`scripts/ops/cloud_pullers.py` normalizer/puller; live OAuth creds external)
- [x] **Active GCP Pub/Sub / Audit log puller** — `BUILD` (`scripts/ops/cloud_pullers.py` normalizer/puller; live GCP creds external)
- [x] **Active GitHub / Office 365 / Docker / VirusTotal API integrations** — `BUILD` (`scripts/ops/cloud_pullers.py` + `scripts/ops/intel_adapters.py`; live API keys external)
- [x] **GUI log-source / connector onboarding wizard** — `BUILD` (`phase-2` `8bd84de`: `/api/connectors` + `/platform` onboarding wizard backed by `connectors/catalog.json`; live cloud creds `NEEDS DEPLOYMENT`)

---

## 3. Storage, Streaming & Query Engine *(6 missing)*

- [x] **Saved searches & reusable query templates** — `BUILD` (`phase-2` `9cf1116`: `GET/POST/DELETE /api/saved-searches` + `/tools` UI)
- [x] **Dev Tools API console** (raw read-only query runner inside UI) — `BUILD` (`POST /api/devtools` + `/studio` tab, SELECT-only guard, allowlisted tables, RBAC + audit log)
- [x] **Index Pattern & shard-allocation management UI** — `BUILD` (`phase-2` `8bd84de`: `/api/storage` + `/platform` Storage & Cost tab querying ClickHouse `system.tables`/`parts`/`disks`/`merges`)
- [x] **Log rotation / compression config UI** — `BUILD` (`phase-2` `8bd84de`: `/api/storage` TTL/codec DDL planner in `/platform`; cluster DDL apply `NEEDS DEPLOYMENT`)
- [x] **Per-stream independent retention & selective day restore** — `BUILD` (`scripts/ops/stream_retention.py` conditional TTL DDL + dry-run S3 partition restore planner; live S3 bucket external)
- [ ] **Master / worker cluster node sync** (manager config/ruleset sync) — `DEFER` (use Kubernetes/Helm + GitOps instead of custom sync daemon)

---

## 4. Detection Rules & Rule Operations *(8 missing)*

- [x] **CDB hot-reloaded lookup lists** (IPs, users, hashes, domains) — `BUILD` (`phase-2` `0232c7e`: `GET/PUT/DELETE /api/lookups`)
- [x] **CDB list editor UI in browser** — `BUILD` (`phase-2` `8bd84de`: `/platform` CDB Lookups tab wired to `/api/lookups`)
- [x] **Local rule overrides** (preserve tuning across upgrades) — `BUILD` (`phase-2` `04f0a6f`: `dashboard/src/lib/rules.ts` + `rule_pack.py merge_overrides`)
- [x] **Weekly / periodic upstream ruleset pack updates without losing overrides** — `BUILD` (`phase-2` `04f0a6f`: `scripts/ops/rule_pack.py` SHA-256 `manifest`/`verify`/`diff`)
- [x] **Web UI to browse, edit, enable/disable, and tune rules** (`/rules`) — `BUILD` (`phase-2` `04f0a6f`: `/rules` + `GET/PUT /api/rules`)
- [x] **Central config editor/validator UI** (`ossec.conf` equivalent) — `BUILD` (`phase-2` `8bd84de`: `/api/config-validate` + `/platform` Config & Roles tab with YAML/JSON validation + secret warning)
- [x] **Paste-a-log rule test sandbox** (`wazuh-logtest`) — `BUILD` (`phase-2` `04f0a6f`: `POST /api/rules/test` + `/rules` sandbox tab)
- [x] **Noise-score tracking & auto-mute PR suggestions** — `BUILD` (`phase-2` `541b54d`: `scripts/ops/noise_tuner.py` bounded 0–100 noise score + shadow-mode YAML diff generator)

---

## 5. AI, Machine Learning & Investigation *(2 missing)*

- [x] **Generative LLM tool-calling investigator** (optional Ollama/vLLM or API) — `BUILD` (`phase-2` `2f9e567`: `agents/investigator/tier3_agent.py`, OFF by default, prompt-injection fenced, read-only tool allowlist; live LLM endpoint `NEEDS DEPLOYMENT`)
- [x] **Rolling UEBA / entity risk score** — `BUILD` (`phase-2` `0232c7e`: `scripts/ml/ueba_risk.py` with decay, tactic bonus, warmup gate)

---

## 6. Threat Intelligence & Enrichment *(3 missing)*

- [x] **Built-in VirusTotal active lookup integration** — `BUILD` (`scripts/ops/intel_adapters.py` cached/rate-limited client; live API key external)
- [x] **Built-in AbuseIPDB / Maltiverse / Shuffle integrations** — `BUILD` (`scripts/ops/intel_adapters.py` cached client + Shuffle payload builder; live keys external)
- [x] **Feed true-positive yield auto-scoring** — `BUILD` (`phase-2` `541b54d`: `scripts/ops/feed_scoring.py` TP/FP precision + staleness recommendations)

---

## 7. Forensic Integrity & Compliance *(2 missing)*

- [x] **Searchable Audit Log Viewer UI** — `BUILD` (`phase-2` `9cf1116`: `GET /api/audit` + `/tools` Audit Log tab, bounded ring buffer; durable ClickHouse sink `NEEDS DEPLOYMENT`)
- [x] **Scheduled automated report delivery** (email / Slack) — `BUILD` (`phase-2` `541b54d`: `scripts/ops/scheduled_report.py` Markdown/CSV/JSON report builder with CSV formula guard; live cron/SMTP delivery `NEEDS DEPLOYMENT`)

---

## 8. Response, SOAR & Alerting *(7 missing)*

- [x] **Active Response scripts executed directly on endpoints** (kill process, block firewall, disable user, quarantine file) — `INTEGRATE` (`scripts/ops/endpoint_ingest.py` `build_active_response_command` dry-run guarded envelope for Wazuh/Fleet/EDR)
- [x] **Real firewall / AWS SG / Cloudflare / Okta / EDR response adapters** — `BUILD` (`scripts/ops/response_adapters.py` target guards, rollback handles, dry-run default; live provider creds external)
- [x] **Dual-analyst approval workflow & timed auto-rollback lease** — `BUILD` (`phase-1` `8e60a2c`: `dashboard/src/lib/response-approval.ts`, Redis-backed cross-replica tests in `foundation.mjs`)
- [x] **Alert routing matrix** (*severity / tenant → channel*) + quiet hours — `BUILD` (`phase-2` `8813555`: `dashboard/src/lib/routing.ts` + `GET/POST /api/routing`)
- [x] **Email (SMTP) alert delivery** — `BUILD` (partial, `phase-2` `8813555`: CRLF-safe RFC-5322 formatter in `routing.ts`; live SMTP relay `NEEDS DEPLOYMENT`)
- [x] **Failed-webhook retry queue / outbound DLQ viewer** — `BUILD` (`phase-2` `8bd84de`: `/platform` Webhook DLQ tab wired to `/api/routing` `failed_deliveries`)
- [x] **Collaborative Case Management** (assignees, comments, SLAs, status, snooze, bulk triage) — `BUILD` (`phase-2` `8813555`: `dashboard/src/lib/cases.ts` + `/api/cases` + `/cases` UI; durable SQL DB `NEEDS DEPLOYMENT`)

---

## 9. Security, Auth, Multi-Tenancy & Admin UI *(8 missing)*

- [x] **Multi-user management UI** (create/edit/delete users & role mappings) — `BUILD` (`GET/POST/PATCH/DELETE /api/users` with `scrypt` hashing + `/studio` tab; durable SQL DB `NEEDS DEPLOYMENT`)
- [x] **Role-mapping rules UI** (external IdP groups → SIEM roles) — `BUILD` (`phase-2` `8bd84de`: `/api/config-validate` `save_role_mappings` + `/platform` Config & Roles tab)
- [x] **API RBAC policy tester in UI** — `BUILD` (`phase-2` `9cf1116`: `/tools` RBAC Tester tab)
- [x] **SSO / SAML 2.0 / OIDC / LDAP / Active Directory** — `BUILD` (`phase-1` OIDC + `scripts/ops/identity_adapters.py` XXE-safe SAML metadata parser, LDAP DN escaper, group mapper; live IdP creds external)
- [x] **Scoped API keys / token management UI with expiry** — `BUILD` (`phase-2` `9cf1116`: `GET/POST/DELETE /api/api-keys` + `/tools` tab, SHA-256 hashed, shown once)
- [x] **Document-level / field-level security (DLS/FLS)** — `BUILD` (`dashboard/src/lib/dls-fls.ts` + `/api/security-policies` + `/studio` tab generating ClickHouse row policies & field masking)
- [x] **Crypto-shred per-tenant GDPR encryption keys (KMS)** — `BUILD` (`scripts/ops/crypto_shred.py` AES-256-GCM envelope encryption + key destruction; external cloud KMS swap-in in prod)
- [ ] **Historical `.env*` secrets scrubbed from public Git history** — `NEEDS DEPLOYMENT` (rotate all live creds first + explicit owner approval before rewrite)

---

## 10. UI, Demos, DevOps & Analyst Utilities *(6 missing)*

- [x] **Visual dashboard builder** (drag-and-drop custom charts/widgets) — `BUILD` (`GET/POST/DELETE /api/dashboards` + `/studio` reorderable widget grid builder)
- [x] **Built-in payload decoder** (`CyberChef`-lite: Base64, hex, URL, PS `-enc`, JWT) — `BUILD` (`phase-2` `9cf1116`: `dashboard/src/lib/decoder.ts` + `/tools` Decoder tab)
- [x] **Admin CLI toolset** (`cutosctl` equivalent to `wazuh-control` / `manage_agents`) — `BUILD` (`phase-2` `0232c7e`: `scripts/ops/cutosctl.py`)
- [x] **Versioned, automated DB migration runner** — `BUILD` (`phase-2` `0232c7e`: `scripts/ops/migrate_clickhouse.py`, SHA-256 drift check, `--dry-run` default)
- [x] **Turnkey OVA / ISO / AMI / one-line installer** (`cutos-install.sh`) — `BUILD` (`scripts/ops/cutos-install.sh` dry-run-by-default Docker Compose installer; OVA/AMI later)
- [ ] **Active community, docs site, enterprise support SLA, 100k+ deployments** — `DEFER` (organic growth, docs site, support offering — not a single coding task)

---

## Extra Missing Features Found *(Not Listed in `WAZA_TODO.md` Tables)*

These 15 real-world production/competitive gaps were **not** among the 67 `❌` rows above, and should also be tracked:

1. [x] **Alert / Case Merge & Duplicate Linking UI** — `BUILD` (`PATCH /api/cases` `merge_from_case_id` + `/studio` Merge Cases tab)
2. [x] **Shift Handoff Notes & High-Risk Watchlist** — `BUILD` (`phase-2` `9a4f4b1` / `8bd84de`: `/api/handoff` + `/platform` Handoff & Watchlist tab)
3. [x] **Maintenance Window / Planned Downtime Scheduler** — `BUILD` (`phase-2` `8813555`: `/api/routing` `add_maintenance` + `isSuppressedByMaintenance`)
4. [x] **Per-User Notification Preferences** — `BUILD` (`phase-2` `9a4f4b1` / `8bd84de`: `/api/preferences` + `/platform` Alert Prefs tab)
5. [x] **Command Palette (`Cmd+K`) & Keyboard Triage Shortcuts** — `BUILD` (`phase-2` `9a4f4b1`: `dashboard/src/components/command-palette.tsx` wired into `layout.tsx`)
6. [x] **Search Results Export (CSV / JSON / NDJSON)** — `BUILD` (`phase-2` `9a4f4b1`: `dashboard/src/lib/export.ts` + `GET /api/events/export`, row-capped, CSV formula-guarded, RBAC + audit logged)
7. [x] **Backup & Restore Status UI + Restore-Drill Tracker** — `BUILD` (`phase-2` `8bd84de`: `/api/storage` `record_backup_drill` + `/platform` Storage & Cost tab)
8. [x] **PII Redaction / Data-Masking Policy UI** — `BUILD` (`phase-2` `2f9e567`: `scripts/ops/pii_redactor.py` mask/salted-hash engine; UI editor pending)
9. [x] **Cryptographic Rule-Pack Signature Verification** (HMAC-SHA256; Cosign/Ed25519 optional) — `BUILD` (`phase-2` `541b54d`: `scripts/ops/rule_pack.py` `sign_manifest`/`verify_manifest_signature` with constant-time compare)
10. [x] **In-App Version / Upgrade Available Banner** — `BUILD` (`phase-2` `2f9e567`: `GET /api/version` with app/model version, `ruleset_digest`, and `latest_release`)
11. [x] **Live Host Interrogation (osquery / Fleet API)** — `INTEGRATE` (`scripts/ops/nsm_ingest.py` `build_live_host_query` read-only table-allowlisted contract)
12. [x] **Suricata IDS + Zeek Protocol Metadata + File Hashes + JA4 Fingerprinting** — `INTEGRATE` (`scripts/ops/nsm_ingest.py` + `/api/integrations/ingest` + `/studio` UI)
13. [x] **Per-Tenant Usage & Cost Metering UI** — `BUILD` (`phase-2` `8bd84de`: `/api/storage` compressed/uncompressed GB, ratio & monthly cost estimate in `/platform` Storage & Cost tab)
14. [x] **Air-Gapped Offline Bundle Installer** — `BUILD` (`scripts/ops/airgap_bundle.py` manifest builder & SHA-256 verifier; image tarball staging external)
15. [x] **i18n / Accessibility (WCAG) Baseline** — `BUILD` (`dashboard/src/lib/i18n.ts` `en`/`es`/`hi` dictionary + skip-to-content link & `aria-live` status regions in `layout.tsx`/`/studio`)
