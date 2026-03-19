SELECT 'raw_logs' as tbl, count() as cnt FROM clif_logs.raw_logs
UNION ALL SELECT 'security_events', count() FROM clif_logs.security_events
UNION ALL SELECT 'process_events', count() FROM clif_logs.process_events
UNION ALL SELECT 'network_events', count() FROM clif_logs.network_events
UNION ALL SELECT 'triage_scores', count() FROM clif_logs.triage_scores
UNION ALL SELECT 'verifier_results', count() FROM clif_logs.verifier_results
