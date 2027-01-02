# Phase 0 · Foundation and deployment status

**Open at 0.5.** Phase 0 establishes authentication, shared state, tracing, artifact integrity and repeatable deployment checks. Local work continues under the [updated roadmap](UPGRADE_ROADMAP.md). The following decisions describe the original gaps and the chosen changes.

**NEEDS DEPLOYMENT** means the indicated live operation has not been performed or verified. The repository remains public by owner choice. No remote refs, deployment secrets or account visibility were changed.

| Pending operation | Scope and evidence needed for closure |
|---|---|
| Service credential rotation · NEEDS DEPLOYMENT | Six historical environment paths, 20 touching revisions. Names found include CLICKHOUSE_PASSWORD, CH_PASSWORD, CLIF_HMAC_KEY, MINIO_ROOT_PASSWORD, GRAFANA_ADMIN_PASSWORD and Redpanda admin, producer and consumer passwords. No authorized deployment or enabled secret manager was identified. Confirm account ownership, rotate at source, deploy, verify and revoke. No secret values were tested. |
| Git history · BLOCKED | Obtain rotation evidence, explicit rewrite approval and a push freeze. Include previous branches, material outside env files, archives and backup bundles in the cleanup plan. Verify with a redacted scan. |
| Remote model storage · NEEDS DEPLOYMENT | HEAD uses 22 LFS pointers. Verify hosted capacity, upload, and compare all hashes after a clean clone. Older revisions still have full blobs. |
| Live rollout · NEEDS DEPLOYMENT | No authorized staging cluster. Exercise distributed DDL, Redpanda replication, pod replacement, loss of a broker or database node, sustained lag recovery and tenant separation there. Local single-node measurements follow below. |

| Item | Decision and observed blocker | Failure modes, costs and dependencies |
| --- | --- | --- |
| 0.1 | Revise. The REST store has no callers and separate INCR/EXPIRE calls can strand keys. Preserve token buckets with a single atomic Redis script. Keep bounded process-local cache and shared JSON on misses. | Budget 500 ms per REST call. Bypass failed cache reads, fail closed on limiter failure. Redis adds a network hop to limited routes, JSON CPU and TTL storage. Use a trusted, dedicated REST endpoint with EVAL support and secrets. Test with local Redis. |
| 0.2 | Pass. Middleware only checks token shape, most handlers lack verification and login always issues admin. Check signed sessions in handlers, default reads to auditor and operations to analyst. | One HMAC per API call, no database. Preserve anonymous login and health, change Compose probe. Share a signing key across pods. Reject malformed roles. |
| 0.6 | Pass. CI lacks render tests. KEDA and HPA can compete for the same workload. | Render default and tenant profiles with synthetic secrets and all Kustomize overlays. Small CI time and binary downloads, no cluster credentials. Rendering cannot prove admission or readiness. |
| 0.5 | **Blocked for history.** Git history includes .env, .env.gcp, .env.gcp-2node, cluster/.env, cluster/.env.pc2 and dashboard/.env.local. Older revisions contain a 91,625,298-byte pickle blob. Local pointers and SHA-256 checks now cover all 22 artifacts. | No live credential inventory, rotation evidence, confirmed LFS remote or approval for rewriting shared refs. Coordinate rotation with service owners before any rewrite. Rewriting changes commit IDs and requires clone, fork and cache cleanup. Check hashes at build/startup, never per event. |
| 0.4 | Revise. Keep persisted and wire identifiers stable, change display names and introduce Cutos auth names with legacy reads. | No data copying or hot-path cost. Renaming topics or groups can replay or skip logs. Roll out compatible readers before dropping legacy identifiers. |
| 0.7 | Revise. Compose uses Go, Kustomize still builds Python with Python-only probes. Align deployments before retiring old code. Preserve existing model files and script entry points where referenced. | Switching consumers requires a drained group, verified offsets and compatible schemas. No cluster available for a live cutover. |
| 0.3 | Revise. Vector rebuilds events and Go and Triage independently consume Kafka. Create context once at ingress and carry it in the payload as well as headers. Reuse the existing Python trace helper. | Random identifiers cost CPU, broker bytes and disk (32 hex characters per stored trace plus timestamps). Validate untrusted fields, preserve old records, use additive DDL before deploying writers. Measure actual throughput and latency on a clock-synchronized cluster before sizing. |

## Local verification log

| Date | Item(s) | Commit | Status & verification |
|---|---|---|---|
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

## Rollout

1. **Rotate exposed credentials.** Treat every historical environment file listed above as exposed. Inventory accounts for ClickHouse, Redpanda, MinIO, Grafana, inter-agent HMAC, dashboard signing and any third-party providers. Replace credentials in the owning services and deployment secret stores, restart consumers, verify connectivity and revoke old credentials. Never paste replacement values in Git. A repeated ClickHouse credential was removed from 43 working-tree files. Its validity is unknown. The current-file pattern scanner does not certify history.
2. **Prepare the database first.** On existing clusters apply [trace_migration.sql](../clickhouse/trace_migration.sql) with a privileged ClickHouse client using `--multiquery`. Check distributed DDL completion on every replica before updating the consumer. Fresh installs have the same fields and view in [schema.sql](../clickhouse/schema.sql). Old writers may keep inserting explicit columns. Roll back applications first and leave the additive fields in place.
3. **Switch the pipeline.** Use the [image build commands](../k8s/README.md) and supply a populated v8 model volume. Hunter and Triage now build from the `agents/` context. When running their Python entry points directly, include the absolute path to `agents/verifier` on `PYTHONPATH` for shared tracing and signing. Regenerate the Vector and ClickHouse ConfigMaps for Kustomize per the base instructions. Stop the retired consumer, check committed offsets and group lag, then start Go with the same consumer group. Never run the Python and Go consumers as independent groups against the same sink. Roll out all publishers and verify new traces before retiring old pods.
4. **Sign messages.** Provision a fresh random `CLIF_HMAC_KEY` for Hunter and Verifier. Without a key they omit signatures. After unsigned backlog drains, set `REQUIRE_HMAC=true` on Verifier (Helm `config.requireHmac=true`). The Verifier then rejects unsigned Hunter results and refuses startup without the key. Signing covers the serialized body including the trace fields. It does not authenticate endpoint telemetry.
5. **Configure the dashboard.** Supply the settings below, deploy one replica first and smoke-test login, logout, reads and a denied write. Check Redis availability before scaling. Use `/api/health` for liveness. `?deep=1` additionally checks ClickHouse. For the optional SecureBank live feed use a dedicated read-only account via `DEMO_CLICKHOUSE_USER` and `DEMO_CLICKHOUSE_PASSWORD`. Never give the demo application an administrator credential.

### Dashboard and Helm

The local credential provider supports one account per deployment. Set `CUTOS_AUTH_USER`, `CUTOS_AUTH_PASS`, `CUTOS_AUTH_SECRET` (32 or more random characters) and `CUTOS_AUTH_ROLE` (defaults to admin for compatibility). Reads and semantic/similarity lookups require auditor or above. Other POSTs require analyst or admin apart from login. Only `/api/auth` and `/api/health` are public. Never reuse signing keys across tenants. Role changes require rotating the signing secret to revoke existing 24-hour tokens immediately.

The chart expects an existing Secret in the target namespace containing the three dashboard credential keys above, `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`, `REDIS_REST_URL`, `REDIS_REST_TOKEN` and, for signed messaging, `CLIF_HMAC_KEY`. See [values.yaml](../charts/cutos/values.yaml) for generated Secret equivalents. Helm defaults to secure cookies. For Compose set `CUTOS_HTTPS=true` with TLS. Trust forwarding headers only behind a proxy that overwrites them (`dashboard.trustProxy` or `CUTOS_TRUST_PROXY=true`). Otherwise login uses a single shared budget. Authenticated limits use the signed subject and route.

Use a private Redis/Valkey REST proxy with GET, SET EX, GETDEL and EVAL support. The chart's network policy allows a same-namespace proxy. External endpoints may require an explicit egress policy. Redis holds sensitive JSON, so protect it like the source data. Use a distinct `CUTOS_STATE_NAMESPACE` for each deployment sharing a backend. Helm derives it from namespace and release. A shared cache miss may add a read and write, each bounded by 500 ms. The per-process cache holds up to 512 keys. Only responses up to 1 MiB are shared. During a Redis outage cached reads can fall back to source queries, while limited endpoints return 503. Use memory mode only for one process. In Helm set `dashboard.sharedState=false,dashboard.hpa.enabled=false,dashboard.replicas=1` together.

### Compatibility and artifact ownership

- New sessions use `cutos_session`. The signed `clif_session` cookie remains readable for compatible sessions. Legacy `CLIF_AUTH_*` and `CLIF_HTTPS` settings are fallbacks. Old pods cannot read the new cookie. Drain them together or expect a new login. Non-default tenants must sign in again.
- Preserve `clif_logs`, `clif_cluster`, `clif_tiered`, Keeper paths, `clif` namespace, labels, PVCs, Compose DNS and volume names, image registry, Kafka consumer groups, event UUID namespace, `clif_event_type`, `x-clif-hmac` and existing metric names. Existing deployments and queries depend on them. The Go module path, CSS selectors and legacy log names remain compatibility identifiers. Prometheus rule groups now use `cutos_*`. Update external group-name filters before reload.
- Active services are `consumer-go/` and `agents/triage/`. Historical source is under `archive/`. The old `agents/triage_v6/models/` directory remains only for artifact migration. The 99 former top-level script files moved to `scripts/ops`, `scripts/ml`, `scripts/security` and `scripts/bench`. Update external schedulers. Use `CLICKHOUSE_PASSWORD` for query scripts. The dashboard verification commands log in with the dashboard environment credentials.
- Verify downloaded artifacts from the repository root with `shasum -a 256 -c agents/models.sha256`. The manifest records this checkout, not an independent authenticity guarantee. Triage checks the v8 LightGBM digest before ONNX loading. For a new release review the published digest, update the manifest and set `MODEL_LGBM_SHA256` to the trusted digest. Never load retired pickle files to check integrity.
- After rotation, obtain explicit approval for the exact history rewrite and coordinate a push freeze. Confirm remote LFS capacity and permissions, preserve an access-controlled recovery copy, migrate all affected refs and remove exposed values from history including non-env files. Verify a clean clone with LFS downloads and a full-history redacted secret scan. Coordinate fresh clones, revoked artifacts, cached refs and forks with repository owners. The local migration is forward-only. Shared history remains unchanged.

### Latency and validation

Vector starts a new trace at the trust boundary and replaces incoming trace and ingress-time fields. Kafka publishers carry the parent in both JSON and a header. Go reads the JSON field for replay compatibility. The following query measures only completed verdicts with valid ingestion clocks. Filter by `trace_id` in each pipeline table to inspect an individual path. Synchronize clocks before interpreting latency.

```sql
SELECT count() AS verdicts, quantiles(0.50, 0.95, 0.99)(latency_ms) AS p50_p95_p99_ms
FROM clif_logs.ingest_to_verdict
WHERE completed_at >= now() - INTERVAL 1 HOUR;
```

The [CI workflow](../.github/workflows/ci.yml) runs deployment rendering, Vector's transform fixture, the v8 model and mocked publisher checks, an embedded ClickHouse migration test, Go tests and the production dashboard integration suite. The latter uses separate Node processes, a local REST bridge and real Redis 7.

#### Single-node verification

The [replay](../demo/playground/README.md) used an Apple M2 with 16 GB unified memory, native Kafka 3.9.1, Vector 0.42, ClickHouse 27.1.1.3074, Go consumer, v8 ONNX Triage, Hunter and HMAC-enforcing Verifier. LanceDB was disabled. One broker, one partition per topic and local MergeTree tables were used. The first repeated fixture reused a hostname and Hunter deduplicated the four escalations. Unique synthetic hostnames now separate runs. Duplicate suppression remains enabled.

| Run | Stored and scored unique traces | Escalated / investigated / cited verdicts | Wall time | Ingest to verdict p50 / p95 / p99 |
|---|---:|---:|---:|---:|
| 10,000 background messages plus four scenario events, 2,329,897 bytes | 10,004 | 4 / 4 / 4 | 3.07 s | 1350 / 1430 / 1430 ms |
| Same size, Hunter process suspended for seven seconds and resumed | 10,004 | 4 / 4 / 4 | 7.84 s | 6951 / 7094 / 7094 ms |

Latency uses only four completed verdicts per run. This checks continuity and bounded backlog recovery. It provides no sustained throughput or HA guarantee. The synthetic burst did not test an abrupt node loss. Compose config passed locally. Container builds, cold start time and peak memory remain unverified. The browser recording uses the native processes. `VERIFY_TRIGGER_ROWS=true` enables independent source-row and active exception checks. A missing or late source row can produce an inconclusive result. Review the 24-hour lookback and query limits before enabling it for backlog processing.

### Verification after resuming work

The combined Python run passed 52 tests. Go module verification, uncached tests, vet and build passed. The 22 artifact hashes and local LFS objects matched. Sigma, connector, DLQ and tracked-file pattern checks passed. Helm strict lint passed for default and tenant/KEDA profiles, and the OIDC profile rendered. Both Compose configurations parsed. The Vector transform test passed with a warning that its test source cannot acknowledge downstream delivery. These checks do not establish lossless delivery.

A clean archive of the committed dashboard passed TypeScript, a production build and 11 Node tests. Local Chrome opened an investigation by the ID in a new offline export, signed in, searched events, previewed containment, changed a model input and downloaded a report. Two-person approvals and denials were tested through the API. The browser test covered preview only. The integration used an isolated loopback database. Prometheus and live LanceDB were absent. The earlier login failure did not recur after adding a Redis readiness check. Its original cause was not established.

The first trace-only check hid five Hunter completions for four alerts. A preliminary high-severity result competed with the full result, and Verifier created an unrelated investigation UUID. Commit `ab25c5b` keeps the immediate Triage alert and publishes one completed Hunter investigation after enrichment. Hunter signs its ID, Go stores it and Verifier carries it forward. Roll out the Go consumer and Verifier before Hunter. Historical rows still require the alert-ID fallback. The current replay checks the number of rows, the shared investigation, alert and trace IDs, and the cited raw event. Rechecking the old burst found zero correctly linked reviews. A later test found two late source rows. Verifier now retries empty results with at most three seconds of total backoff, plus query time. Missing evidence still prevents a positive confirmation.

The following runs used the same M2 setup and payload described above. Each sent 2,329,897 bytes of synthetic JSON. Latencies use four completed verdicts per run.

| Native run | Unique rows stored and scored | Investigations / reviews / linked citations | Wall time | p50 / p95 / p99 |
|---|---:|---:|---:|---:|
| After the linkage and retry fix | 10,004 | 4 / 4 / 4 | 2.36 s | 1348 / 1397 / 1397 ms |
| Graceful Hunter shutdown during processing and restart | 10,004 | 4 / 4 / 4 | 2.36 s | 1408 / 1452 / 1452 ms |
| Fresh burst after restart | 10,004 | 4 / 4 / 4 | 2.32 s | 1369 / 1413 / 1413 ms |

The shutdown let the first process drain its work. Sudden node loss, broker failover and sustained multi-node load are **NEEDS DEPLOYMENT**. Docker was unavailable locally. The current hosted workflow, Redpanda container startup, peak memory and 90-second target are unverified.

### Operating the partial upgrades

- **Identity.** Register the HTTPS callback `/api/auth` at `CUTOS_PUBLIC_ORIGIN`. Configure `CUTOS_OIDC_ISSUER`, `CUTOS_OIDC_CLIENT_ID`, `CUTOS_OIDC_CLIENT_SECRET`, `CUTOS_TENANT_ID` and the required `CUTOS_OIDC_GROUP_ADMIN`, `CUTOS_OIDC_GROUP_ANALYST` or `CUTOS_OIDC_GROUP_AUDITOR` mappings. The issuer disables local password login. Configure `CUTOS_OIDC_SCOPE` if needed so the signed ID token supplies matching `tenant_id`, `groups` and `amr` containing `mfa`. Test in a separate deployment before switching login. Use a separate data plane per tenant until isolation is verified.
- **Search and analysis.** Hybrid search rechecks up to 50 candidate IDs in ClickHouse. The analyst query catalog accepts only supported read-only plans. The XAI panel compares the original LightGBM output with one model input set to zero. It cannot establish causality. See the [playground instructions](../demo/playground/README.md) for export verification. Preserve the digest separately.
- **Containment.** Leave execution disabled outside the isolated demo. The demo requires `CUTOS_SOAR_DEMO_EXECUTION=true`, `SECUREBANK_URL` and the same dedicated `CUTOS_SOAR_TOKEN` of at least 32 characters on both services. Configure `CUTOS_PROTECTED_TARGETS` and the ClickHouse allowlist. Missing data or at least 10% of the previous 15 minutes of discarded events blocks a new containment request. This is a traffic proxy. Two different signed analyst or admin identities must agree within five minutes. Shared Redis must support GETDEL. Leases last 60–7,200 seconds. SQLite at `CUTOS_LEASE_DB` must be shared by the demo workers. Expiry is enforced on lookup and the health probe records expirations.
- **Collection.** From the repository root, set `KAFKA_BROKERS` and supply broker client settings through `CUTOS_KAFKA_CONFIG` as needed. Use the JSONL IDs from [the catalog](../connectors/catalog.json) and keep cursors on durable storage. A crash after broker acknowledgement and before a SQLite commit can replay records. Investigate rotated or truncated files before changing the cursor.
- **Schema review.** The profile command runs offline. It suppresses sample values and arbitrary field names. It proposes only stable, bounded numeric counters. The VRL expects a decoded JSON object, CSV columns already mapped to named strings, or a syslog line in `.message` with its priority prefix. Review the output before wiring a dedicated transform to `route_by_type`. Do not also route the original sample. Review the fixed source name, view name, seven-day retention and access rights before applying any DDL. An empty projection produces no view.
- **Feed and cost reports.** The feed file is a JSON array with `name`, `url` and optional `token_env`, `ttl_days`, `min_confidence`. Use `CH_URL` for the poller and `CLICKHOUSE_HOST` and HTTP `CLICKHOUSE_PORT` for reports. Supply credentials through the environment. The optional price estimates 30 days from message bytes and table compression. It excludes other columns, compute and replicas.
- **DLQ.** Preview reads a specific broker record without committing an offset. Only reviewed raw-log corrections are supported. Add `--apply --state /path/to/replays.sqlite3` to send after review. Keep that receipt database across invocations. The acknowledgement and database write are separate operations, so inspect ambiguous failures before retrying.

Example invocations use local sample paths and illustrative broker coordinates. Use `--follow` on the collector for append-only files.

```sh
python -m connectors.collect profile sample.jsonl --format jsonl
python -m connectors.collect zeek events.jsonl --host sensor01 --checkpoint cursors.sqlite3
python scripts/security/poll_stix_feed.py --feeds feeds.json --state feeds.sqlite3 --interval 900
python scripts/ops/check_sources.py --price-per-gib-month 0.10
python -m scripts.ops.replay_dlq --topic dead-letter --partition 0 --offset 0 --corrected repaired.json
```

## Follow-on feasibility decisions

The Phase 0 release gate remains in force. The requested follow-on work can be exercised on synthetic events and isolated services. The table records design decisions, not completion claims.

| Area | Gate and cost |
|---|---|
| 13 Playground | Revise. The existing Compose file targets a cluster. Derive single-node tables from the real schema, reuse the actual model and agent processes, and send only benign synthetic telemetry. Cap batch sizes and bind browser access to loopback. Profile startup, peak memory and lag separately. |
| 4 Detection | Revise. Hunter evaluates string templates and the backtester only sees keywords. Use one bounded selection grammar for online and offline matching, fixed fields, RE2 and parameterized ClickHouse queries. Reject unsupported syntax. No rule imports without licensing, compatible sources and labeled backtests. |
| 7 Investigation | Revise. Verifier already checks timeline, IOC and feedback. Require trace-linked event citations and explicit missing evidence before trusting a hypothesis. Restrict expensive history lookups to escalations. Calibration needs analyst labels. No new LLM dependency. |
| 8 Analyst tools | Revise. Existing chat echoes text and SHAP labels refer to perturbation scores. Use deterministic read-only query plans, expose actual evidence and distinguish perturbations from causal findings. Bound rows and time. |
| 9 Response | Revise. A request boolean cannot establish independent approval. Keep real dispatch disabled by default. Protect control-plane targets and require tested rollback and separate approver identities before enabling high-risk containment. |
| 10 Integrity | Revise. Existing Merkle checks depend on a live database. Export a bounded, offline-verifiable record set. A separately retained root is necessary for authenticity. WORM requires a configured locked bucket and retention authority. |
| 11 Identity | Block shared production tenancy. Current policies are examples and local auth has one account. Require a real IdP registration, separate access policies, cross-tenant negative tests and a KMS lifecycle before key erasure. |
| 2 Connectors | Revise. Catalog validation alone cannot prove ingestion. Start with bounded file imports and durable acknowledgements. SaaS cursors require provider credentials and rate limits. Never generate executable DDL from incoming keys. |
| 1 Search | Revise. Existing text and semantic routes use separate stores. Bound vector candidates to high-signal records, recheck filters against ClickHouse, and tolerate vector outages. Do not enable new indexes without insertion benchmarks. |
| 5 Network | Revise. Handle Zeek and Suricata as JSON without decrypting traffic. Packet capture remains off pending legal approval, sensor privileges, a tested byte cap and expiry. |
| 6 Intelligence | Revise. STIX parser and HTTP poller exist. Reuse TTL parsing, bound downloads and retries, and isolate feed failures. Feed yield requires historical decisions and provider credentials. |
| 12 Scale | Revise. Use measured ingest counts, verdict latency and per-table byte counts. Broker recovery and HA claims require dedicated multi-node failure tests. Corrected poison messages need bounded replay and broker acknowledgement. |
| 3 Endpoint | Block privileged sensor installation. Sysmon and Vector assets exist. A flight recorder requires approved endpoints, host authentication, redaction and hard caps on memory and retention. |
| 2 Schema proposals | Revise. The collector has fixed projections and Vector rebuilds the event. Profile an offline sample before any broker connection. Limit input to 1,000 rows, 8 MiB and 64 top-level keys. Withhold arbitrary names and values. Only fixed operational counters can appear in generated VRL or SQL. New storage duplicates a subset of raw data, so require review of local retention, source wiring and permissions. No automatic deployment. |
