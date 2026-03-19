SELECT query_id, elapsed, query_kind, substring(query, 1, 120) as q FROM system.processes ORDER BY elapsed DESC LIMIT 20;
