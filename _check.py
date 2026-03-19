import clickhouse_connect, sys
lines = []
try:
    c = clickhouse_connect.get_client(host='localhost', port=8123, username='clif_admin', password='Cl1f_Ch@ngeM3_2026!', database='clif_logs')
    for t in ['raw_logs','security_events','network_events','triage_scores','hunter_investigations','verifier_results']:
        r = c.query(f'SELECT count() FROM {t}')
        lines.append(f'{t}: {r.result_rows[0][0]:,}')
except Exception as e:
    lines.append(f'ERROR: {e}')
with open(r'c:\CLIF\_check_results.txt', 'w') as f:
    f.write('\n'.join(lines) + '\n')
