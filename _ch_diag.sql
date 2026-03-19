SELECT 'merges' as what, count() as cnt FROM system.merges
UNION ALL
SELECT 'mutations', count() FROM system.mutations WHERE is_done = 0
UNION ALL
SELECT 'processes', count() FROM system.processes;
