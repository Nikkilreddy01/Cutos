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

## Results by department

Phase 1 remains open. The items below distinguish implemented paths from engineering work still needed. The deployment label applies only to testing or operating those paths with live dependencies.

| # | Available locally | Remaining engineering work |
|---|---|---|
|1|The search page uses GET and reads the ClickHouse data envelope. Hybrid mode runs a security event search and a separate LanceDB historical incident search concurrently. A 2.5 s semantic timeout preserves lexical results. Filters and pagination incompatible with the second search return 400. The export includes the active rule digest and model version, supports Parquet and can request S3 Object Lock.|Benchmark selective indexes. Archive the actual model and rule artifacts and support historical re-execution beyond the exported projection.|
|2|Checkpointed JSONL export ingestion, explicit field projection, bounded schema proposals and a 15-minute control monitor.|Native SaaS API authentication, pagination and provider envelopes. Validate generated projections against each deployment. File input expects one extracted record per line.|
|3|Local 60-second sensor buffer with separate trusted trigger channel, byte and event caps. Sysmon and Tetragon export projection.|Install sensors and authenticate the host-specific trigger channel. No fleet control plane or guaranteed delivery of the flushed data.|
|4|Existing bounded AST, 19 production rules and one experimental rule. Label leakage and ambiguous string labels fixed in backtests. Tactic tags are inventory only.|Aggregation, temporal correlation, migration of legacy SQL rules, curated 200+ rules, labeled attack corpus, per-rule CI publication and deploy-aware tuning.|
|5|Zeek and Suricata export projection preserves supplied JA4, JA4S and JA4T fields. No packet payloads collected.|Live sensor configuration, fingerprint extraction and consent-gated session PCAP slicing, hashing and anchoring.|
|6|HTTP snapshot poller with bounded retries, 8 MiB limit, conditional requests and per-feed SQLite state. Timer templates support separate feeds. Existing IOC expiry remains in effect.|Native TAXII pagination, MISP, OTX and abuse.ch adapters, behavioral correlation and outcome-based feed ranking.|
|7|Opt-in review adds structured exception reasons, validated ATT&CK technique identifiers and optional bounded host history to the existing citation checks. Chat uses fixed query intents with no LLM calls.|Independent calibration, feedback-to-training pipeline, candidate shadow evaluation and a review of all external model integrations.|
|8|Chat offers three fixed reports with SQL, elapsed time, result counts and explicit empty results. Playground Markdown includes stage timeline, matched trace and row citations, digest and containment advice.|Investigation-specific feature editing and rescoring, export from the authenticated investigation page, and evidence review beyond the synthetic scenario.|
|9|Server execution defaults off. Direct routes and playbooks check target classification and reserved targets. Server configuration owns webhook destination. Browser test verifies only an approved fixture reaches the adapter.|Traffic-based risk, two distinct approvers, durable leases, rollback audit and production adapters. Keep live execution off.|
|10|Existing offline verifier, citation-aware report and scheduled-check CLI for dropped categories and disabled or missing rules.|Unified batched ledger, external timestamps or object lock, automated notification delivery. S3 retention confirmation still needs live testing. A downloaded digest needs an independent trusted copy.|
|11|Existing signed deployment tenant checks and Redis partitioning. Semantic requests restrict table names, limit counts and disallow arbitrary filters.|Federation, MFA, SCIM, fourth role, audited temporary access, full propagation, row policies, vector namespaces and key lifecycle. Keep separate stores per deployment.|
|12|Reviewed DLQ repair publishing uses the catalog mapping. The control report counts message bytes over the selected sources. These bytes do not represent storage costs.|Broker-side DLQ selection, stage-specific repair validation, cost attribution, retention controller, distributed HA and recovery tests.|
|13|Existing synthetic replay, media and Go tests. Added dashboard Chromium test and Markdown download assertion.|Validate the unmodified container build, laptop startup budget and continuous recovery. Dashboard browser tests use fixtures and check the investigations page, not an entire live case.|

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
| 2027-01-01 | #2, #7, #10, #13 | `ef79b29` | With local runtime substitutions, 10,004/10,004 scored, 4/4 cited. Chromium timeline download and offline verification passed. One broker input survived restart without resend. Stock Docker build blocked by Alpine package access. |
| 2027-01-01 | #1, #10, #13 | `e3f314e` | 47 Python tests passed. Four live local replay records included model and rule versions. JSON and Parquet verified against the separate root. S3 retention was mocked and **NEEDS DEPLOYMENT**. |

## Verification and reproduction

The final CI Python selection ran 47 tests successfully on Python 3.12. The 22 model checksums, 20 Sigma files, DLQ and connector validators and tracked-file secret pattern scan passed. The scan cannot attest to historical credentials. Go tests passed with Go 1.24 and modules verified against go.sum. Dashboard checks used Node 24, local Inter assets through the Next font override, a production build, six passing Node tests with real Redis, and the Chromium tests. The dashboard tests use HTTP fixtures for data and actions. They do not demonstrate live containment or full tenant isolation.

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
