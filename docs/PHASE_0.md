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

## Rollout

1. **Rotate exposed credentials.** Treat every historical environment file listed above as exposed. Inventory accounts for ClickHouse, Redpanda, MinIO, Grafana, inter-agent HMAC, dashboard signing and any third-party providers. Replace credentials in the owning services and deployment secret stores, restart consumers, verify connectivity and revoke old credentials. Never paste replacement values in Git. A repeated ClickHouse credential was removed from 43 working-tree files. Its validity is unknown. The current-file pattern scanner does not certify history.
2. **Prepare the database first.** On existing clusters apply [trace_migration.sql](../clickhouse/trace_migration.sql) with a privileged ClickHouse client using `--multiquery`. Check distributed DDL completion on every replica before updating the consumer. Fresh installs have the same fields and view in [schema.sql](../clickhouse/schema.sql). Old writers may keep inserting explicit columns. Roll back applications first and leave the additive fields in place.
3. **Switch the pipeline.** Use the [image build commands](../k8s/README.md) and supply a populated v8 model volume. Hunter and Triage now build from the `agents/` context. When running their Python entry points directly, include the absolute path to `agents/verifier` on `PYTHONPATH` for shared tracing and signing. Regenerate the Vector and ClickHouse ConfigMaps for Kustomize per the base instructions. Stop the retired consumer, check committed offsets and group lag, then start Go with the same consumer group. Never run the Python and Go consumers as independent groups against the same sink. Roll out all publishers and verify new traces before retiring old pods.
4. **Sign messages.** Provision a fresh random `CLIF_HMAC_KEY` for Hunter and Verifier. Without a key they omit signatures. After unsigned backlog drains, set `REQUIRE_HMAC=true` on Verifier (Helm `config.requireHmac=true`). The Verifier then rejects unsigned Hunter results and refuses startup without the key. Signing covers the serialized body including the trace fields. It does not authenticate endpoint telemetry.
5. **Configure the dashboard.** Supply the settings below, deploy one replica first and smoke-test login, logout, reads and a denied write. Check Redis availability before scaling. Use `/api/health` for liveness. `?deep=1` additionally checks ClickHouse. For the optional SecureBank live feed use a dedicated read-only account via `DEMO_CLICKHOUSE_USER` and `DEMO_CLICKHOUSE_PASSWORD`. Never give the demo application an administrator credential.

### Dashboard and Helm

The local credential provider supports one account per deployment. Set `CUTOS_AUTH_USER`, `CUTOS_AUTH_PASS`, `CUTOS_AUTH_SECRET` (32 or more random characters) and `CUTOS_AUTH_ROLE` (defaults to admin for compatibility). Reads and semantic/similarity lookups require auditor or above. Other POSTs require analyst or admin apart from login. Only `/api/auth` and `/api/health` are public. Never reuse signing keys across tenants. Role changes require rotating the signing secret to revoke existing 24-hour tokens immediately.

The chart expects an existing Secret in the target namespace containing the three dashboard credential keys above, `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`, `REDIS_REST_URL`, `REDIS_REST_TOKEN` and, for signed messaging, `CLIF_HMAC_KEY`. See [values.yaml](../charts/cutos/values.yaml) for generated Secret equivalents. Helm defaults to secure cookies. For Compose set `CUTOS_HTTPS=true` with TLS. Trust forwarding headers only behind a proxy that overwrites them (`dashboard.trustProxy` or `CUTOS_TRUST_PROXY=true`). Otherwise login uses a single shared budget. Authenticated limits use the signed subject and route.

Use a private Redis/Valkey REST proxy with GET, SET EX and EVAL support. The chart's network policy allows a same-namespace proxy. External endpoints may require an explicit egress policy. Redis holds sensitive JSON, so protect it like the source data. Use a distinct `CUTOS_STATE_NAMESPACE` for each deployment sharing a backend. Helm derives it from namespace and release. A shared cache miss may add a read and write, each bounded by 500 ms. The per-process cache holds up to 512 keys. Only responses up to 1 MiB are shared. During a Redis outage cached reads can fall back to source queries, while limited endpoints return 503. Use memory mode only for one process. In Helm set `dashboard.sharedState=false,dashboard.hpa.enabled=false,dashboard.replicas=1` together.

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
