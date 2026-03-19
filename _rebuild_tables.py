"""Drop and recreate all 6 CLIF ingestion tables in ClickHouse."""
import subprocess, sys

CH_CONTAINER = "clif-clickhouse01"
CH_USER = "clif_admin"
CH_PASS = "Cl1f_Ch@ngeM3_2026!"
CH_DB = "clif_logs"

TABLES = ["raw_logs", "security_events", "process_events", "network_events", "triage_scores", "verifier_results"]

# DDL extracted from SHOW CREATE TABLE
CREATE_DDLS = {
"raw_logs": """
CREATE TABLE clif_logs.raw_logs
(
    `event_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `timestamp` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `received_at` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `level` LowCardinality(String) CODEC(ZSTD(1)),
    `source` LowCardinality(String) CODEC(ZSTD(1)),
    `message` String CODEC(ZSTD(3)),
    `metadata` Map(String, String) CODEC(ZSTD(3)),
    `user_id` String DEFAULT '' CODEC(ZSTD(1)),
    `ip_address` IPv4 DEFAULT toIPv4('0.0.0.0') CODEC(ZSTD(1)),
    `request_id` String DEFAULT '' CODEC(ZSTD(1)),
    `anchor_tx_id` String DEFAULT '' CODEC(ZSTD(1)),
    `anchor_batch_hash` String DEFAULT '' CODEC(ZSTD(1)),
    INDEX idx_message message TYPE tokenbf_v1(30720, 2, 0) GRANULARITY 1,
    INDEX idx_user_id user_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_ip ip_address TYPE minmax GRANULARITY 4,
    INDEX idx_req_id request_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/raw_logs', '{replica}')
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (source, level, timestamp, event_id)
TTL toDateTime(timestamp) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(timestamp) + toIntervalDay(30) TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(90)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600, ttl_only_drop_parts = 0
""",

"security_events": """
CREATE TABLE clif_logs.security_events
(
    `event_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `timestamp` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `severity` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `category` LowCardinality(String) CODEC(ZSTD(1)),
    `source` LowCardinality(String) CODEC(ZSTD(1)),
    `description` String CODEC(ZSTD(3)),
    `user_id` String DEFAULT '' CODEC(ZSTD(1)),
    `ip_address` IPv4 DEFAULT toIPv4('0.0.0.0') CODEC(ZSTD(1)),
    `hostname` String DEFAULT '' CODEC(ZSTD(1)),
    `mitre_tactic` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `mitre_technique` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `ai_confidence` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `ai_explanation` String DEFAULT '' CODEC(ZSTD(3)),
    `raw_log_event_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `anchor_tx_id` String DEFAULT '' CODEC(ZSTD(1)),
    `metadata` Map(String, String) CODEC(ZSTD(3)),
    INDEX idx_category category TYPE set(100) GRANULARITY 4,
    INDEX idx_severity severity TYPE minmax GRANULARITY 4,
    INDEX idx_mitre_t mitre_tactic TYPE set(50) GRANULARITY 4,
    INDEX idx_user_id user_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_ip ip_address TYPE minmax GRANULARITY 4,
    INDEX idx_desc description TYPE tokenbf_v1(30720, 2, 0) GRANULARITY 1
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/security_events', '{replica}')
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (category, severity, timestamp, event_id)
TTL toDateTime(timestamp) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(timestamp) + toIntervalDay(30) TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(180)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600
""",

"process_events": """
CREATE TABLE clif_logs.process_events
(
    `event_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `timestamp` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `hostname` String DEFAULT '' CODEC(ZSTD(1)),
    `pid` UInt32 DEFAULT 0 CODEC(Delta(4), ZSTD(1)),
    `ppid` UInt32 DEFAULT 0 CODEC(Delta(4), ZSTD(1)),
    `uid` UInt32 DEFAULT 0 CODEC(ZSTD(1)),
    `gid` UInt32 DEFAULT 0 CODEC(ZSTD(1)),
    `binary_path` String DEFAULT '' CODEC(ZSTD(3)),
    `arguments` String DEFAULT '' CODEC(ZSTD(3)),
    `cwd` String DEFAULT '' CODEC(ZSTD(3)),
    `exit_code` Int32 DEFAULT -1 CODEC(ZSTD(1)),
    `container_id` String DEFAULT '' CODEC(ZSTD(1)),
    `pod_name` String DEFAULT '' CODEC(ZSTD(1)),
    `namespace` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `syscall` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `is_suspicious` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `detection_rule` String DEFAULT '' CODEC(ZSTD(1)),
    `anchor_tx_id` String DEFAULT '' CODEC(ZSTD(1)),
    `metadata` Map(String, String) CODEC(ZSTD(3)),
    INDEX idx_binary binary_path TYPE tokenbf_v1(10240, 2, 0) GRANULARITY 1,
    INDEX idx_pid pid TYPE minmax GRANULARITY 4,
    INDEX idx_container container_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_ns namespace TYPE set(200) GRANULARITY 4,
    INDEX idx_syscall syscall TYPE set(500) GRANULARITY 4
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/process_events', '{replica}')
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (hostname, timestamp, pid, event_id)
TTL toDateTime(timestamp) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(timestamp) + toIntervalDay(30) TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(90)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600
""",

"network_events": """
CREATE TABLE clif_logs.network_events
(
    `event_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `timestamp` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `hostname` String DEFAULT '' CODEC(ZSTD(1)),
    `src_ip` IPv4 DEFAULT toIPv4('0.0.0.0') CODEC(ZSTD(1)),
    `src_port` UInt16 DEFAULT 0 CODEC(ZSTD(1)),
    `dst_ip` IPv4 DEFAULT toIPv4('0.0.0.0') CODEC(ZSTD(1)),
    `dst_port` UInt16 DEFAULT 0 CODEC(ZSTD(1)),
    `protocol` LowCardinality(String) DEFAULT 'TCP' CODEC(ZSTD(1)),
    `direction` LowCardinality(String) DEFAULT 'outbound' CODEC(ZSTD(1)),
    `bytes_sent` UInt64 DEFAULT 0 CODEC(Delta(8), ZSTD(1)),
    `bytes_received` UInt64 DEFAULT 0 CODEC(Delta(8), ZSTD(1)),
    `duration_ms` UInt32 DEFAULT 0 CODEC(ZSTD(1)),
    `pid` UInt32 DEFAULT 0 CODEC(Delta(4), ZSTD(1)),
    `binary_path` String DEFAULT '' CODEC(ZSTD(3)),
    `container_id` String DEFAULT '' CODEC(ZSTD(1)),
    `pod_name` String DEFAULT '' CODEC(ZSTD(1)),
    `namespace` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `dns_query` String DEFAULT '' CODEC(ZSTD(3)),
    `geo_country` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `is_suspicious` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `detection_rule` String DEFAULT '' CODEC(ZSTD(1)),
    `anchor_tx_id` String DEFAULT '' CODEC(ZSTD(1)),
    `metadata` Map(String, String) CODEC(ZSTD(3)),
    INDEX idx_src_ip src_ip TYPE minmax GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE minmax GRANULARITY 4,
    INDEX idx_dst_port dst_port TYPE minmax GRANULARITY 4,
    INDEX idx_protocol protocol TYPE set(20) GRANULARITY 4,
    INDEX idx_dns dns_query TYPE tokenbf_v1(10240, 2, 0) GRANULARITY 1,
    INDEX idx_container container_id TYPE bloom_filter(0.01) GRANULARITY 4
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/network_events', '{replica}')
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (src_ip, dst_ip, timestamp, event_id)
TTL toDateTime(timestamp) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(timestamp) + toIntervalDay(30) TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(90)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600
""",

"triage_scores": """
CREATE TABLE clif_logs.triage_scores
(
    `score_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `event_id` UUID CODEC(ZSTD(3)),
    `timestamp` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `source_type` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `hostname` String DEFAULT '' CODEC(ZSTD(1)),
    `source_ip` String DEFAULT '' CODEC(ZSTD(1)),
    `user_id` String DEFAULT '' CODEC(ZSTD(1)),
    `template_id` String DEFAULT '' CODEC(ZSTD(1)),
    `template_rarity` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `combined_score` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `lgbm_score` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `eif_score` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `arf_score` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `score_std_dev` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `agreement` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `ci_lower` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `ci_upper` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `asset_multiplier` Float32 DEFAULT 1. CODEC(ZSTD(1)),
    `adjusted_score` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `action` Enum8('discard' = 0, 'monitor' = 1, 'escalate' = 2) CODEC(ZSTD(1)),
    `ioc_match` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `ioc_confidence` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `mitre_tactic` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `mitre_technique` LowCardinality(String) DEFAULT '' CODEC(ZSTD(1)),
    `shap_top_features` String DEFAULT '' CODEC(ZSTD(3)),
    `shap_summary` String DEFAULT '' CODEC(ZSTD(3)),
    `features_stale` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `model_version` String DEFAULT '' CODEC(ZSTD(1)),
    `disagreement_flag` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    INDEX idx_source_type source_type TYPE set(50) GRANULARITY 4,
    INDEX idx_action action TYPE set(5) GRANULARITY 4,
    INDEX idx_combined combined_score TYPE minmax GRANULARITY 4,
    INDEX idx_adjusted adjusted_score TYPE minmax GRANULARITY 4,
    INDEX idx_template template_id TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_hostname hostname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_ioc ioc_match TYPE set(2) GRANULARITY 4,
    INDEX idx_disagree disagreement_flag TYPE set(2) GRANULARITY 4
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/triage_scores', '{replica}')
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (source_type, action, timestamp, score_id)
TTL toDateTime(timestamp) + toIntervalDay(7) TO VOLUME 'warm', toDateTime(timestamp) + toIntervalDay(30) TO VOLUME 'cold', toDateTime(timestamp) + toIntervalDay(90)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600
""",

"verifier_results": """
CREATE TABLE clif_logs.verifier_results
(
    `verification_id` UUID DEFAULT generateUUIDv4() CODEC(ZSTD(3)),
    `investigation_id` UUID CODEC(ZSTD(3)),
    `alert_id` UUID CODEC(ZSTD(3)),
    `started_at` DateTime64(3) DEFAULT now64() CODEC(Delta(8), ZSTD(3)),
    `completed_at` Nullable(DateTime64(3)) CODEC(ZSTD(3)),
    `status` Enum8('pending' = 0, 'running' = 1, 'verified' = 2, 'false_positive' = 3, 'inconclusive' = 4, 'failed' = 5) CODEC(ZSTD(1)),
    `verdict` Enum8('true_positive' = 1, 'false_positive' = 2, 'inconclusive' = 3) CODEC(ZSTD(1)),
    `confidence` Float32 DEFAULT 0. CODEC(ZSTD(1)),
    `evidence_verified` UInt8 DEFAULT 0 CODEC(ZSTD(1)),
    `merkle_batch_ids` Array(String) CODEC(ZSTD(3)),
    `timeline_json` String DEFAULT '' CODEC(ZSTD(3)),
    `ioc_correlations` String DEFAULT '' CODEC(ZSTD(3)),
    `priority` Enum8('P4' = 0, 'P3' = 1, 'P2' = 2, 'P1' = 3) CODEC(ZSTD(1)),
    `recommended_action` String DEFAULT '' CODEC(ZSTD(3)),
    `analyst_summary` String DEFAULT '' CODEC(ZSTD(3)),
    `report_narrative` String DEFAULT '' CODEC(ZSTD(3)),
    `evidence_json` String DEFAULT '' CODEC(ZSTD(3)),
    INDEX idx_verdict verdict TYPE set(5) GRANULARITY 1,
    INDEX idx_priority priority TYPE set(5) GRANULARITY 1,
    INDEX idx_status status TYPE set(10) GRANULARITY 1
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/verifier_results', '{replica}')
PARTITION BY toYYYYMMDD(started_at)
ORDER BY (verdict, started_at, verification_id)
TTL toDateTime(started_at) + toIntervalDay(30) TO VOLUME 'warm', toDateTime(started_at) + toIntervalDay(90) TO VOLUME 'cold', toDateTime(started_at) + toIntervalDay(365)
SETTINGS index_granularity = 8192, storage_policy = 'clif_tiered', merge_with_ttl_timeout = 3600
"""
}

def run_ch(query):
    """Run a query via docker exec clickhouse-client."""
    cmd = [
        "docker", "exec", CH_CONTAINER,
        "clickhouse-client",
        "--user", CH_USER,
        "--password", CH_PASS,
        "--database", CH_DB,
        "--query", query
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        return False, result.stderr.strip()
    return True, result.stdout.strip()

print("=" * 60)
print("CLIF ClickHouse: DROP + RECREATE tables")
print("=" * 60)

# Phase 1: DROP
print("\n--- Phase 1: DROP tables ---")
for t in TABLES:
    ok, msg = run_ch(f"DROP TABLE IF EXISTS clif_logs.{t} SYNC")
    status = "OK" if ok else f"FAIL: {msg}"
    print(f"  DROP {t}: {status}")

# Phase 2: CREATE
print("\n--- Phase 2: CREATE tables ---")
for t in TABLES:
    ddl = CREATE_DDLS[t].strip()
    ok, msg = run_ch(ddl)
    status = "OK" if ok else f"FAIL: {msg}"
    print(f"  CREATE {t}: {status}")

# Phase 3: VERIFY
print("\n--- Phase 3: VERIFY counts ---")
total = 0
for t in TABLES:
    ok, msg = run_ch(f"SELECT count() FROM {t}")
    if ok:
        cnt = int(msg.strip())
        total += cnt
        print(f"  {t}: {cnt}")
    else:
        print(f"  {t}: ERROR - {msg}")

print(f"\n  TOTAL: {total}")
print("\nDONE" if total == 0 else "\nWARNING: tables not empty!")
