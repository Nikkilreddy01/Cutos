TRUNCATE TABLE IF EXISTS clif_logs.raw_logs ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.security_events ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.process_events ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.network_events ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.triage_scores ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.verifier_results ON CLUSTER 'clif_cluster';
TRUNCATE TABLE IF EXISTS clif_logs.pipeline_metrics ON CLUSTER 'clif_cluster';
SELECT 'raw_logs' as t, count() as c FROM clif_logs.raw_logs UNION ALL SELECT 'security_events', count() FROM clif_logs.security_events UNION ALL SELECT 'process_events', count() FROM clif_logs.process_events UNION ALL SELECT 'network_events', count() FROM clif_logs.network_events;
