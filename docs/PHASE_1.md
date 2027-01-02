# Phase 1 engineering record

## Feasibility decisions before implementation

These decisions apply to the checkout at 68efa87. Each row identifies a failure mode, local design and operational dependency. No local test establishes capacity or availability.

| # | Gate | Existing behavior, risk and decision |
|---|---|---|
|1|Revise|Event search scans concatenated columns. Reuse the Lance service for an optional separate result set with a timeout. Avoid mixing scores, ignoring filters or indexing every event. Additional network latency and embedding RAM require measurement. Replay needs versioned rules, models and locked storage.|
|2|Revise|Catalog validation cannot detect a lost category. Monitor configured source/category pairs in bounded windows. Require explicit expectations to avoid cardinality growth. Provider APIs need credentials, durable cursors and rate budgets.|
|3|Revise|Use existing Sysmon forwarding and user-space JSON events. Bound memory by bytes and age and require a separate trusted signal. Kernel validation requires a privileged sensor host.|
|4|Revise|Compiler and backtest exist. Invalid labels and matching against labels bias metrics. Reject ambiguous data and report sample counts. Review rule licensing, CPU per selection and representative negatives before import.|
|5|Revise|Preserve sensor-provided fingerprints without decrypting traffic. Defer packet collection pending consent, disk budget and retention policy.|
|6|Revise|Single STIX fetch has no retry budget. Cap downloaded bytes and bound transient retries. Schedule independent feeds with separate credentials. Avoid unlimited joins or embedding raw traffic.|
|7|Revise|Case review already checks evidence. Use deterministic templates for chat, no raw logs in model instructions. Candidate evaluation needs independent labels and shadow compute.|
|8|Pass|Chat returns a placeholder. Use a fixed read-only query vocabulary with query timing and counts. Limit scan time and avoid fabricated evidence. Re-scoring needs exact feature and model versions.|
|9|Revise|Direct and playbook paths dispatch independently. Centralize fail-closed target checks with dry-run default. Self-lockout is more expensive than manual escalation. Distributed approvals and leases need durable state and independent identities.|
|10|Revise|Offline proof verification exists. Detect missing telemetry against explicit control expectations. WORM retention and external trust roots require provisioned storage and a legal retention decision.|
|11|Revise|Sessions already validate deployment tenant. Keep isolated deployments and restrict search namespaces. Shared storage requires authenticated routing, row policies, IdP and KMS rotation tests.|
|12|Revise|DLQ topic mapping exists. Validate bounded operator-corrected records before explicit publish, preserve provenance, require delivery acknowledgement. Replay consumes broker capacity and may duplicate after failure.|
|13|Pass|Existing playground has browser and Go checks. Extend compiled dashboard integration tests. Keep synthetic fixtures isolated from live containment. Docker image pulls and model RAM affect first start.|

## Progress log

| Date | Items | Commit | Evidence and limitations |
|---|---|---|---|
| 2027-01-01 | #2–6, #10, #12 | `426f328` | 46 Python tests passed, 20 rules validated, 22 model checksums verified. **NEEDS DEPLOYMENT** for broker delivery, production sensors, systemd scheduling and live feeds. |
| 2027-01-01 | #1, #7–9, #11, #13 | `9c7ff6f` | Dashboard build and 6 Node tests passed with Redis and HTTP fixtures. Go tests passed. Markdown output checked in Node. **NEEDS DEPLOYMENT** for live data, identity and response integrations. |
| 2027-01-01 | #9, #13 | `e5c619c` | Local Chromium passed login and hybrid search UI, investigation page navigation, allowed and refused SOAR requests against a fixture, and compliance JSON retrieval. Live integrations **NEEDS DEPLOYMENT**. |
| 2027-01-01 | #7 | `e4dad77` | 46 Python tests passed with a mocked ClickHouse review. Bounded baseline query on deployed replicas **NEEDS DEPLOYMENT**. No probability calibration claim. |
| 2027-01-01 | #2, #7, #10, #13 | `ef79b29` | With local runtime substitutions, 10,004/10,004 scored, 4/4 cited. Chromium timeline download and offline verification passed. One broker input survived restart without resend. Stock Docker build blocked by Alpine package access. |
| 2027-01-01 | #1, #10, #13 | `e3f314e` | 47 Python tests passed. Four live local replay records included model and rule versions. JSON and Parquet verified against the separate root. S3 retention was mocked and **NEEDS DEPLOYMENT**. |
| 2027-01-01 | #4 | `658a045` | 21 rules validated. Embedded ClickHouse executed the two aggregate batches. Seven labeled synthetic examples across three rules passed. Four local replay citations and the Chromium export verified. Real corpus evaluation remains open. |
| 2027-01-01 | #4 | `260e5e1` | Rule noise query ran on the local ClickHouse service. Embedded tests checked duplicate alerts, latest labels, missing baselines and spike suggestions. Deployment correlation is still open. |
| 2027-01-01 | #12 | `4a2a717` | 50 Python tests passed. The single-node cost report found nine raw-log sources and twenty tagged window rules. Production price validation and multi-node accounting **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #4 | `c7666f4` | Compiled 200 attributed SigmaHQ detections, checked empty events and replayed one synthetic pair. Independent labels and live Windows workloads **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #3–4 | `ae59990` | Two Vector 0.42 tests passed including Sysmon ancestry at central ingest. Windows agent execution **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #11 | `d5021ac` | Production dashboard build, six foundation tests and local TLS provider test passed. Enterprise issuer configuration **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #6 | `745a20d` | 55 Python tests passed including native snapshot adapters and invalid continuation handling. Live provider limits and credentials **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #2 | `278f998` | Connector validator and 58 Python tests passed including six API fixtures and broker failure recovery. Live AWS and SaaS windows **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #8, #10 | `6727310` | Production build, seven Node tests and two Chromium case downloads passed. Live incident proof reconciliation **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #2, #10 | `9797235` | 59 Python tests passed including failed delivery, retry, deduplication and recovery. Timer and receiver validation **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #1 | `24fc20d` | Embedded ClickHouse selected idx_message and returned the same five matches on both test tables. Dashboard build, seven Node tests and Chromium passed. Representative workload **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #12 | `1d0f733` | 60 Python tests passed including incomplete broker ranges, private capture and the repair gate. Live offset selection **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #7–8 | `fe3818e` | 62 Python tests passed including ClickHouse feedback writes and held-out scoring. Dashboard build, seven Node tests and Chromium review passed. Independent calibration **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #4 | `a3209d1` | Five compiler tests and the synthetic replay benchmark passed. CI checks aggregate hit counts against labeled predictions. Independent data **NEEDS DEPLOYMENT**. |
| 2027-01-02 | #9 | `b5c7bac` | 64 Python tests, dashboard build, eight Node tests and Chromium passed. Two replicas consumed one approval. Demo leases survived reopening, renewed, expired and rolled back. Real adapters and traffic coverage **NEEDS DEPLOYMENT**. |

## Results by department

Phase 1 remains open. The items below distinguish implemented paths from engineering work still needed. The deployment label applies only to testing or operating those paths with live dependencies.

| # | Available locally | Remaining engineering work |
|---|---|---|
|1|Exact token mode targets existing per-column indexes. Hybrid mode runs a security event search and a separate LanceDB historical incident search concurrently. A 2.5 s semantic timeout preserves lexical results. Filters and pagination incompatible with the second search return 400. The export includes the active rule digest and model version, supports Parquet and can request S3 Object Lock.|Benchmark production distributions. Archive the actual model and rule artifacts and support historical re-execution beyond the exported projection.|
|2|Fixed-window AWS and SaaS collectors with acknowledged pagination, checkpointed JSONL export ingestion, explicit field projection, bounded schema proposals and a 15-minute control monitor.|Validate generated projections against each deployment. File input expects one extracted record per line.|
|3|Local 60-second sensor buffer with separate trusted trigger channel, byte and event caps. Sysmon and Tetragon export projection.|Install sensors and authenticate the host-specific trigger channel. No fleet control plane or guaranteed delivery of the flushed data.|
|4|19 production, two experimental and 200 opt-in community process rules. Hunter batches window aggregates, supports ordered host tactics and reports noise. CI publishes synthetic metrics for three rules.|Independently labeled attack data, full per-rule evaluation, broader sequence syntax and deployment-aware tuning.|
|5|Zeek and Suricata export projection preserves supplied JA4, JA4S and JA4T fields. No packet payloads collected.|Live sensor configuration, fingerprint extraction and consent-gated session PCAP slicing, hashing and anchoring.|
|6|TAXII 2.1, MISP, OTX, URLhaus and STIX snapshot poller with bounded retries, 8 MiB limit, conditional requests and per-feed SQLite state. Timer templates support separate feeds. Existing IOC expiry remains in effect.|Behavioral correlation and outcome-based feed ranking.|
|7|Opt-in review adds structured exception reasons, validated ATT&CK technique identifiers and optional bounded host history to the existing citation checks. Chat uses fixed query intents with no LLM calls. Analyst labels feed a scheduled shadow calibration evaluation.|Independent calibration, full model retraining and a review of all external model integrations.|
|8|Chat offers three fixed reports with SQL, elapsed time, result counts and explicit empty results. Authenticated Markdown exports identify missing source rows and batch hashes. Playground Markdown includes stage timeline, matched trace and row citations, digest and containment advice.|Investigation-specific feature editing and rescoring, and evidence review beyond synthetic scenarios.|
|9|Server execution defaults off. Direct routes and playbooks check target classification and reserved targets. Server configuration owns webhook destination. Optional HTTP traffic assessment and Redis dual approvals gate dispatch. SecureBank uses expiring SQLite leases and records release history.|Production adapter integration, distributed lease storage and external audit anchoring. Keep live execution off.|
|10|Existing offline verifier, citation-aware report and scheduled drift checks with change and recovery notifications for dropped categories and disabled or missing rules.|Unified batched ledger, external timestamps or object lock. S3 retention confirmation still needs live testing. A downloaded digest needs an independent trusted copy.|
|11|OIDC with MFA and four roles, signed deployment tenant checks and Redis partitioning. Semantic requests restrict table names, limit counts and disallow arbitrary filters.|SAML, SCIM, audited temporary access, full propagation, row policies, vector namespaces and key lifecycle. Keep separate stores per deployment.|
|12|DLQ offset capture and reviewed repair publishing use the catalog mapping. The optional cost report uses system.parts and system.query_log for local storage and query attribution.|Stage-specific repair validation, distributed cost accounting, retention controller, distributed HA and recovery tests.|
|13|Existing synthetic replay, media and Go tests. Added dashboard Chromium test and Markdown download assertion.|Validate the unmodified container build, laptop startup budget and continuous recovery. Browser tests cover case downloads using fixtures. A full live case still needs validation.|

## Operating notes

Use the repository root with the Python CI dependencies in place. Keep state files outside Git on durable storage.

- Run `python scripts/ops/collect_exports.py profile sample.jsonl` or add `--format csv` or `--format syslog`. Only the first 1,000 lines and 32 safe keys are proposed. Text and sensitive keys are masked. Review the DDL, VRL, privacy implications of numeric identifiers and selected destination before applying anything. The tool never applies changes.
- Run `python scripts/ops/collect_exports.py k8s audit.jsonl` to validate up to 1,000 newline-terminated records. Source names and category keys are in `CATEGORY`. Use extracted Workspace events, Entra directory audits, JSON VPC records and Zeek records with an explicit path. The collector timestamps receipt and retains category and optional fingerprints only. Do not use this projection for full-fidelity archival.
- For reviewed DLQ bodies, use the configured queue name in place of k8s. Supply independent broker configuration in `CUTOS_KAFKA_CONFIG` as a librdkafka JSON object. Only `--send --state /durable/path.sqlite` publishes. Use `--follow` only on append-only feeds. Process each rotated file completely before removal. SQLite tracks device, inode and offset with a trailing-content check. Delivery is at least once and intentionally serial. A crash after acknowledgement can duplicate a record. Re-sign corrected signed bodies upstream.
- Schedule `python scripts/ops/control_drift.py connectors/controls.example.json` with a reviewed control list, CH_URL, CLICKHOUSE_USER and CLICKHOUSE_PASSWORD. Exit 2 indicates alerts, 1 indicates execution failure. Choose frequent categories. A quiet category can be legitimate.
- For local endpoint testing, pipe a sensor JSONL stream to `python scripts/ops/flight_recorder.py --hostname HOST` and attach an independently trusted pipe to descriptor 3 carrying matching hostname and final_score or trigger_score. Threshold defaults to 0.9. Protect stdout as sensitive evidence. A slow sink can block reads. The recorder retains at most 8 MiB of payload and 20,000 records.
- For each snapshot feed, install the templates under scripts/ops/systemd on a systemd host with the checkout and virtual environment at /opt/cutos and /opt/cutos/.venv. Use a root-owned /etc/cutos/feeds/NAME.env with FEED_URL, CH_URL and required credentials. Enable the cutos-feed@NAME.timer instance. Each instance has separate state. A server without ETags returns full snapshots. System service validation here could not create /run/systemd.
- Set VERIFY_TRIGGER_ROWS=true and optionally VERIFY_HOST_BASELINE=true for the Verifier. Baselines exclude today, cap reads at two million rows and time out after two seconds server-side. Missing history is explicit. Active allowlist reasons deployment, bastion, ci_runner and scanner are recognized. Repeated activity alone never exonerates an event.
- Keep CUTOS_SOAR_EXECUTE unset for dry runs. The isolated test uses a comma-separated CUTOS_SOAR_LOW_RISK list of action-prefixed targets such as block_ip:192.0.2.12. A request flag alone cannot override the server gate. The current adapter is for the demo only.

## Detection and cost reporting

Hunter replaces the 19 legacy SQL templates with validated Cutos aggregate definitions. Migrate custom detection.clickhouse entries before deployment. Both validation and Hunter reject raw SQL rules. Restart Hunter after installing the new definitions. Keep the previous code and rule directory together for rollback.

The query groups are limited to 32 rules per batch, two threads, two seconds and two million rows read per query. The current rules use one network and one security batch for a trigger with both keys. The interval includes both endpoints and ends at the event timestamp. Live input without a timestamp uses the current time. A missing grouping key or failed aggregate query leaves only independent keyword evidence for OR rules. The experimental sequence requires two to eight strictly ordered tactics for one host. Missing telemetry and delayed inserts can still lead to missed matches.

Run these commands from the repository root.

```sh
python3 -m tests.sigma_benchmark
python3 scripts/security/backtest_sigma.py --rule agents/hunter/sigma/rules/security/active_scanning.yml --events triggers.jsonl --history /path/to/chdb-copy --minutes 15
python3 scripts/ops/control_drift.py connectors/controls.example.json --rule-noise
python3 scripts/ops/control_drift.py connectors/controls.example.json --cost 0.02 0.005
```

For window backtests use a local copy of a chDB database with the corresponding clif_logs tables and timestamped trigger records. An optional boolean is_attack supplies the label. A missing history is an error. The CI artifact sigma-synthetic-regression reports precision, recall, false-positive rate and sample counts for seven constructed cases. These test query semantics. They do not estimate operational detection quality.

The rule monitor deduplicates by alert and rule, takes the most recent incident label and compares the last 24 hours with the preceding seven days. At least five alerts and five times a positive baseline trigger a suggestion. It never edits rules or suppresses alerts. Unknown labels are excluded. Reviewers label incidents, so the reported fraction is an imperfect proxy for individual rule quality.

The cost example supplies illustrative USD per decimal GB-month and USD per decimal GB scanned. Replace both rates with your own. The storage estimate assumes 30 days at the current daily logical volume and a shared raw_logs compression ratio. Investigation counts use unique nonempty trace identifiers. Query costs allocate successful tagged aggregate reads equally among batch members. Use a full day of query logs after rollout before comparing to 24-hour alert counts. Untagged queries, expired logs, replication and other nodes are outside this estimate. The optional report needs access to system.parts and system.query_log. Exit 2 means the report contains alerts.

## Verification and reproduction

The latest local CI Python selection ran 64 tests successfully on Python 3.12. The 22 model checksums, 21 Sigma files, DLQ and connector validators and tracked-file secret pattern scan passed. The scan cannot attest to historical credentials. Go tests passed with Go 1.24 and modules verified against go.sum. Dashboard checks used Node 24, local Inter assets through the Next font override, a production build, eight passing Node tests with real Redis and a local TLS issuer, and the Chromium tests. The dashboard tests use HTTP fixtures for data and actions. They do not demonstrate live containment or full tenant isolation.

The unmodified playground image build could not access the Alpine repositories. A workspace-only override used Python 3.12 slim with mounted wheels, the locally compiled static Go binary and Hunter's heuristic path. The local stack ran Redpanda, ClickHouse 25.3, Vector 0.42, the Go consumer, Triage, Hunter, Verifier and the viewer. The override is not part of the supported deployment configuration. The stock build and laptop timing target remain unverified.

- The initial loopback-only health check gave a false positive. The image entrypoint now initializes ClickHouse and the probe checks its service address. The viewer joins a second bridge so its port publishes on host loopback while the data services stay internal.
- The real ClickHouse test exposed an incompatible FINAL clause on the MergeTree allowlist. The corrected query and baseline query executed successfully. The replay browser test now rejects a failed exception lookup.
- A single-node synthetic run sent 10,004 events totaling 2,329,897 bytes. All 10,004 had unique stored traces and scores. Four escalated, with four investigations, citations and verdicts. The measured run took 9.17 seconds. This run preceded the final rule digest change. After that change the four-stage browser replay passed again. No sustained EPS or HA claim follows.
- One synthetic Kubernetes record reached Redpanda and ClickHouse. Rerunning the importer with the same state submitted zero duplicates. The monitor returned exit 2 with only the deliberately absent Sysmon source flagged. Vector validated a sample generated transform. A local pipe test flushed an event on a matching trigger.
- Chromium downloaded the timeline and evidence. The local verifier checked the four-record JSON and the resulting Parquet independently against the viewer log root. The export recorded model 8.0.0 and a ruleset digest. The live evidence rows reported missing external anchors. No cloud objects were written.

Run the Python selection after installing the CI dependencies, then use the playground instructions in [the replay guide](../demo/playground/README.md).

```sh
python3 -m unittest $(grep -oE 'tests/test_[a-z_]+.py' .github/workflows/ci.yml)
(cd consumer-go && go test ./...)
docker compose -f docker-compose.playground.yml config -q
```

**NEEDS DEPLOYMENT** covers production identity and storage, privileged sensors, real provider credentials and benchmarks, Object Lock retention checks, and multi-node failure and soak testing. The pending code in the department table must also be implemented before those features can be considered shipped.

## January 2 operating notes

### Audit API windows

Run from the repository root. Install boto3 for AWS and confluent-kafka for acknowledged publishing. Configure a unique account label and a fixed, closed time range. For example, set `CUTOS_AUDIT_WINDOW` to the JSON below and run `python -m scripts.ops.collect_audit cloudtrail` with read-only AWS credentials from the SDK chain.

```json
{"account":"lab","region":"us-east-1","start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"}
```

For `vpc`, add the CloudWatch Logs `group` containing default 14-field version 2 records. CloudTrail uses regional management event history. Kubernetes audit uses the existing append-only JSONL path. For SaaS, supply `account` and an operator-controlled HTTPS `url` with a bounded query instead of AWS parameters. Keep secrets out of URLs. Set `CUTOS_AUDIT_TOKEN` separately.

| Source | Endpoint | Authentication |
|---|---|---|
| github | GitHub organization audit log | Bearer |
| okta | System Log with explicit since and until | SSWS |
| entra | Microsoft Graph auditLogs/directoryAudits | Bearer |
| workspace | Admin Reports activities for one application | Bearer |

Dry runs read up to five pages without checkpoints. Add `--send --state /durable/audit.sqlite` and supply `CUTOS_KAFKA_CONFIG` to publish category projections to raw-logs. Use a private state directory per destination. Repeat the identical configuration until complete, then advance the time window externally. Checkpoints commit per page. A failed page can repeat acknowledged records. Handle expired tokens, late arrivals and window overlaps operationally. The collector neither refreshes access tokens nor schedules windows.

### Process rules

Rebuild the review pack with `python scripts/security/import_process_rules.py /path/to/sigma` at SigmaHQ revision `86223ef5ee00a64404d07253280f726a5ec75d73`. Keep the bundled Detection Rule License and individual credits. Only 326 of 1,193 candidate files passed the importer filters. The first 200 by severity and ID are disabled by default. Run `python scripts/security/backtest_sigma.py --community-id UUID --events labeled.jsonl` on normalized process rows with boolean is_attack before selecting IDs. Set comma-separated `CUTOS_SIGMA_IDS` on both Triage and Hunter. The allowlist is operator-managed. The software does not enforce a minimum precision.

Only escalated CreateProcess tasks reach this path. Restrict access to hunter-tasks because command lines can contain secrets. Each selected string is limited to 8,192 characters. Hunter uses local RE2 over the process projection. ClickHouse historical scans do not include every parent field. Synthetic tests establish parser behavior only.

### Provider snapshots

In the existing per-feed timer environment, set `FEED_PROVIDER` to stix (default), taxii (collection objects), misp (attributes/restSearch), otx (subscribed pulses) or urlhaus (abuse.ch recent URLs). Use `FEED_URL` and optional `STIX_FEED_TOKEN`. The poller sends a bearer token for STIX and TAXII, raw Authorization for MISP, X-OTX-API-KEY for OTX or Auth-Key for URLhaus. Always use HTTPS with credentials.

ETag checkpoints apply to STIX snapshots only. Native adapters refetch bounded snapshots, at most eight pages of 8 MiB each and 50,000 distinct indicators. Oversized feeds fail before insertion. Narrow their scope upstream. Native non-STIX indicators use confidence 70 as a local default. These scores do not measure historical yield.

### Single sign-on

Register the HTTPS redirect URI at `CUTOS_PUBLIC_ORIGIN` plus `/api/auth`. Configure `CUTOS_AUTH_SECRET` with at least 32 random characters, `CUTOS_TENANT_ID`, `CUTOS_OIDC_ISSUER`, `CUTOS_OIDC_CLIENT_ID`, `CUTOS_OIDC_CLIENT_SECRET` and a JSON `CUTOS_OIDC_GROUP_ROLES` map such as `{"operations":"analyst","reports":"read_only"}`. Use a trusted issuer with RS256, authorization code flow and S256 PKCE. The ID token must contain groups mapping to one distinct role and an amr array containing mfa. The tenant claim defaults to tid matching the deployment tenant. Override its name and value with `CUTOS_OIDC_TENANT_CLAIM` and `CUTOS_OIDC_TENANT`.

Test the issuer before setting `CUTOS_OIDC_REQUIRED=true`. Required mode rejects password sign-in and pre-existing local sessions. Group changes apply on next login. Sessions expire within an hour or at ID token expiry, whichever comes first. The read_only role can access metrics, compliance and MITRE coverage. Keep stores separate per deployment. No shared-store isolation is implied.

### Indexed search and incident evidence

Use Message token on the search page for a single case-sensitive alphanumeric token. The API accepts `mode=token` with the existing table parameter. It searches message, description, binary_path or dns_query according to the table. Text retains substring matching across columns.

Run `python scripts/ops/benchmark_search.py` with chDB installed. On one synthetic 500,000-row test, plain and indexed tables each returned five matches. Median warm durations over five reads were 46.042 ms and 17.879 ms respectively. Stored sizes were 5,668,157 and 5,837,256 bytes. The indexed plan used idx_message. This fixed-order local run cannot establish production throughput or insert overhead. No new global index was enabled.

Open an authenticated investigation and choose Download Markdown. Review the finding, source row identifiers, recorded anchor hash, timeline and recommended action. Missing rows and hashes are marked unverified. A report can contain sensitive messages. Keep it in restricted storage. Batch verification uses only recorded batch IDs. Time overlap does not prove that a row belongs to a batch.

### Notification delivery and queue inspection

Install the cutos-drift service and timer under scripts/ops/systemd for five-minute checks. Configure the service-readable /etc/cutos/controls.json from the example. Supply CH_URL, CLICKHOUSE_USER, CLICKHOUSE_PASSWORD, CUTOS_DRIFT_URL and optional CUTOS_DRIFT_TOKEN in root-owned /etc/cutos/drift.env. Use a trusted HTTPS receiver. The first alert and later changes send up to 256 control summaries plus the total. Recovery sends a resolved status. The SQLite state advances only on HTTP success. If delivery or the check fails, monitor the unit failure independently. The local environment denied system-level systemd verification under /run/systemd. Service startup and live delivery remain **NEEDS DEPLOYMENT**.

Set CUTOS_DLQ_READ_CONFIG to a read-only librdkafka configuration. Run `python -m scripts.ops.select_dlq raw-logs-dlq 0 123 /private/review.jsonl --count 5` with a real retained offset. This selects one contiguous range of up to 100 records without committing offsets. A private file holds base64 originals and SHA-256 digests. Treat it as sensitive. A gap, tombstone or oversized record aborts publishing the file. Inspect and repair offline, then create a separate reviewed JSONL input for collect_exports. Captured envelopes are rejected as replay input. This command supports the named catalog queues only. The separate generic dead-letter stream requires its own routing review.

### Analyst feedback and candidate scoring

From an investigation, an analyst or administrator may record a true positive, false positive or unknown. The API uses the authenticated subject, stored alert ID and trigger score. The dashboard database principal needs insert permission on feedback_labels. The most recent review wins, including unknown, which removes that alert from scoring. Labels train only the shadow calibration model.

Run `python -m scripts.ops.shadow_feedback` or install cutos-shadow.service and cutos-shadow.timer with CH_URL, CLICKHOUSE_USER and CLICKHOUSE_PASSWORD in /etc/cutos/shadow.env. The hourly job considers up to 20,000 latest reviewed alerts over 90 days. It fits a monotonic score mapping on the earliest 75% of the sample and evaluates raw and candidate Brier scores on the later holdout. Timestamp ties stay together. It reports insufficient labels below 150 training records, 200 total records or ten examples of each class in either split. Drift metrics compare trigger scores across the split. Review selection bias and mixed model versions limit interpretation. Production decisions are unchanged.

### Containment controls

Leave CUTOS_SOAR_EXECUTE false. Direct actions and playbooks also require an explicit execution request and approval. Configure CUTOS_SOAR_LOW_RISK with exact reviewed action and target pairs such as `block_ip:192.0.2.12` for isolated tests. Hard exclusions and unclassified targets remain blocked. The demo now requires the same private CUTOS_RESPONSE_TOKEN of at least 32 characters on both services. Use an isolated trusted network or TLS. Only the response adapter receives this credential.

CUTOS_SOAR_DUAL lists reviewed pairs requiring a second analyst. CUTOS_SOAR_TRAFFIC=true adds the same requirement when the target accounts for 40% or more of recent successful HTTP events. This uses raw_logs metadata status codes 200–399 over 15 minutes and ip_address or user_id. Validate field coverage and the meaning of the IP before relying on it. This measures observed event share, not downstream service dependencies. Missing aggregate data or query errors stop dispatch.

For a dual approval, submit identical action, target, investigation UUID and reason through two distinct federated analyst or administrator identities within five minutes. The first request stays blocked. The second consumes the shared Redis approval atomically. Repeated approvals by the same subject cannot satisfy it. The gate requires Redis REST and fails closed on unavailable state.

The SecureBank demo stores leases and audit history in a single-host SQLite volume. CUTOS_LEASE_SECONDS defaults to 7200 with a 60–7200 range. An approved repeat renews the deadline. Expiry is enforced on access and recorded on the next lookup or replacement. The history records the effective expiry time even when no worker was running. Manual rollback uses the unblock routes. This is a local audit trail. It needs external retention controls before production use.
