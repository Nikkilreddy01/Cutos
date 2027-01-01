-- Trace migration. Apply before rolling out the Go consumer.
ALTER TABLE clif_logs.raw_logs ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.security_events ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.process_events ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.network_events ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.triage_scores ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.hunter_investigations ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.verifier_results ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS trace_id String DEFAULT '' CODEC(ZSTD(1));
ALTER TABLE clif_logs.verifier_results ON CLUSTER 'clif_cluster' ADD COLUMN IF NOT EXISTS ingest_ms UInt64 DEFAULT 0 CODEC(Delta, ZSTD(1));

CREATE VIEW IF NOT EXISTS clif_logs.ingest_to_verdict ON CLUSTER 'clif_cluster' AS
SELECT trace_id, alert_id, completed_at,
       toUnixTimestamp64Milli(completed_at) - toInt64(ingest_ms) AS latency_ms
FROM clif_logs.verifier_results
WHERE trace_id != '' AND ingest_ms > 0 AND completed_at IS NOT NULL
  AND ingest_ms <= toUnixTimestamp64Milli(completed_at);
