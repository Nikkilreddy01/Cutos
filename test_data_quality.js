const http = require('http');

function req(method, path, body) {
  return new Promise((resolve) => {
    const opts = { hostname: '0.0.0.0', port: 3001, path, method, headers: body ? { 'Content-Type': 'application/json' } : {}, timeout: 20000 };
    const r = http.request(opts, (res) => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ s: res.statusCode, d: JSON.parse(d) })); });
    r.on('error', e => resolve({ s: 0, d: { error: e.message } }));
    r.on('timeout', () => { r.destroy(); resolve({ s: 0, d: { error: 'TIMEOUT' } }); });
    if (body) r.write(JSON.stringify(body));
    r.end();
  });
}

async function main() {
  let pass = 0, fail = 0;
  function check(name, ok, detail) {
    if (ok) { pass++; console.log(`  OK  ${name}: ${detail}`); }
    else { fail++; console.log(`  FAIL ${name}: ${detail}`); }
  }

  console.log('===== DASHBOARD DATA VERIFICATION =====\n');

  // 1. Dashboard / Metrics
  console.log('--- Dashboard Metrics ---');
  let r = await req('GET', '/api/metrics');
  check('Total events', r.d.totalEvents > 0, r.d.totalEvents);
  check('Ingest rate', r.d.ingestRate !== undefined, r.d.ingestRate);
  check('Active alerts', r.d.activeAlerts > 0, r.d.activeAlerts);
  check('Severity dist', r.d.severityDistribution?.length > 0, r.d.severityDistribution?.length + ' levels');
  check('Table counts', Object.keys(r.d.tableCounts || {}).length > 0, JSON.stringify(r.d.tableCounts).slice(0, 100));
  check('MITRE tactics', r.d.mitreTopTechniques?.length > 0, r.d.mitreTopTechniques?.length + ' techniques');
  check('AI pipeline', r.d.aiPipeline?.triageTotal > 0, 'triageTotal=' + r.d.aiPipeline?.triageTotal);
  check('Risk score', r.d.riskScore !== undefined, r.d.riskScore);
  check('Evidence batches', r.d.evidenceBatches > 0, r.d.evidenceBatches);

  // 2. Alerts
  console.log('\n--- Alerts ---');
  r = await req('GET', '/api/alerts');
  check('Alerts list', r.d.alerts?.length > 0, r.d.alerts?.length + ' alerts');
  check('High severity count', r.d.high > 0, r.d.high);
  const firstAlert = r.d.alerts?.[0];
  check('Alert has ID', !!firstAlert?.id, firstAlert?.id?.slice(0, 36));
  check('Alert has severity', firstAlert?.severity !== undefined, 'severity=' + firstAlert?.severity);
  check('Alert has triage', firstAlert?.triageScore !== undefined || firstAlert?.ai_confidence !== undefined, 'triage/ai present');

  // 3. Investigations
  console.log('\n--- Investigations ---');
  r = await req('GET', '/api/investigations');
  check('Investigation list', r.d.investigations?.length > 0, r.d.investigations?.length + ' investigations');
  const inv = r.d.investigations?.[0];
  check('Has ID', !!inv?.investigation_id, inv?.investigation_id?.slice(0, 36));
  check('Has status', !!inv?.status, inv?.status);
  check('Has severity', !!inv?.severity, inv?.severity);
  check('Has finding type', !!inv?.finding_type, inv?.finding_type);

  // 4. Investigation detail
  console.log('\n--- Investigation Detail ---');
  const invId = inv?.investigation_id || '180e3a30-cd74-4534-b2f0-03ad4b405ae2';
  r = await req('GET', '/api/investigations/' + invId);
  const detail = r.d.investigation;
  check('Detail loaded', !!detail, 'loaded');
  check('Has summary', !!detail?.summary, detail?.summary?.slice(0, 80));
  check('Has evidence_json', !!detail?.evidence_json, typeof detail?.evidence_json);
  check('Has MITRE tactics', Array.isArray(detail?.mitre_tactics), detail?.mitre_tactics?.join(','));
  check('Has hostname', !!detail?.hostname, detail?.hostname);
  check('Has recommended_action', !!detail?.recommended_action, detail?.recommended_action?.slice(0, 60));

  // 5. Create Investigation (full flow)
  console.log('\n--- Create Investigation Flow ---');
  const alertId = firstAlert?.id || '298b8b20-510d-5913-9a7c-a96d099cf644';
  r = await req('POST', '/api/investigations/create', { alertIds: [alertId] });
  check('Create returns 201', r.s === 201, 'status=' + r.s);
  check('Returns investigation_id', !!r.d.investigation_id, r.d.investigation_id);
  if (r.d.investigation_id) {
    const newInv = await req('GET', '/api/investigations/' + r.d.investigation_id);
    check('New inv fetchable', !!newInv.d.investigation, 'loaded');
    check('New inv has summary', !!newInv.d.investigation?.summary, newInv.d.investigation?.summary?.slice(0, 60));
  }

  // 6. Evidence / Chain of Custody
  console.log('\n--- Evidence Chain of Custody ---');
  r = await req('GET', '/api/evidence/chain');
  check('Batches exist', r.d.batches?.length > 0, r.d.batches?.length + ' batches');
  check('Has Merkle root', !!r.d.batches?.[0]?.merkleRoot, r.d.batches?.[0]?.merkleRoot?.slice(0, 20) + '...');
  check('Has table name', !!r.d.batches?.[0]?.tableName, r.d.batches?.[0]?.tableName);
  check('Has event count', r.d.batches?.[0]?.eventCount > 0, r.d.batches?.[0]?.eventCount);
  check('Summary total anchored', r.d.summary?.totalAnchored > 0, r.d.summary?.totalAnchored);
  check('Summary chain length', r.d.summary?.chainLength > 0, r.d.summary?.chainLength);

  // 7. XAI / Explainability
  console.log('\n--- XAI / Explainability ---');
  r = await req('GET', '/api/ai/xai');
  check('XAI available', r.d.available === true, 'available=' + r.d.available);
  check('Global features', r.d.globalFeatures?.length > 0, r.d.globalFeatures?.length + ' features');
  check('Top feature', !!r.d.globalFeatures?.[0]?.feature, r.d.globalFeatures?.[0]?.feature);

  r = await req('GET', '/api/ai/xai/radar');
  check('Radar data', Object.keys(r.d).length > 0, Object.keys(r.d).join(','));

  r = await req('GET', '/api/ai/xai/boundary');
  check('Boundary data', Object.keys(r.d).length > 0, Object.keys(r.d).join(','));

  r = await req('GET', '/api/ai/xai/drift');
  check('Drift data', Object.keys(r.d).length > 0, Object.keys(r.d).join(','));

  // 8. Threat Intel
  console.log('\n--- Threat Intelligence ---');
  r = await req('GET', '/api/threat-intel');
  check('IOCs present', r.d.iocs?.length > 0, r.d.iocs?.length + ' IOCs');
  check('IOC has type', !!r.d.iocs?.[0]?.type, r.d.iocs?.[0]?.type);
  check('IOC has confidence', r.d.iocs?.[0]?.confidence > 0, r.d.iocs?.[0]?.confidence);
  check('IOC has MITRE', !!r.d.iocs?.[0]?.mitre, r.d.iocs?.[0]?.mitre);
  check('MITRE stats', r.d.mitreStats?.length > 0 || r.d.attackTimeline?.length > 0, 'present');

  // 9. Reports
  console.log('\n--- Reports ---');
  r = await req('GET', '/api/reports');
  check('Total events', r.d.summary?.totalEvents > 0, r.d.summary?.totalEvents);
  check('Events by table', r.d.eventsByTable?.length > 0, r.d.eventsByTable?.length + ' tables');
  check('Evidence count', r.d.summary?.evidenceBatches > 0, r.d.summary?.evidenceBatches);

  r = await req('GET', '/api/reports/ml');
  check('ML TP/FP ratio', r.d.tpFpRatio?.total > 0, 'total=' + r.d.tpFpRatio?.total);

  r = await req('GET', '/api/reports/download?type=incident&format=json');
  check('Report download', r.s === 200, 'status=' + r.s);

  // 10. AI Agents
  console.log('\n--- AI Agents ---');
  r = await req('GET', '/api/ai/agents');
  check('Agents list', r.d.agents?.length > 0, r.d.agents?.length + ' agents');
  check('Agent has name', !!r.d.agents?.[0]?.name, r.d.agents?.[0]?.name);
  check('Agent has status', !!r.d.agents?.[0]?.status, r.d.agents?.[0]?.status);

  // 11. Semantic Search (LanceDB)
  console.log('\n--- Semantic Search (LanceDB) ---');
  r = await req('GET', '/api/lancedb');
  check('LanceDB connected', r.d.status === 'ok' || r.d.connected === true, 'status=' + r.d.status);

  r = await req('POST', '/api/semantic-search', { query: 'brute force login attack', limit: 3 });
  check('Semantic results', r.d.results?.length > 0, r.d.results?.length + ' results');
  check('Result has score', r.d.results?.[0]?._distance !== undefined || r.d.results?.[0]?.score !== undefined, 'has distance/score');

  // 12. Live Feed
  console.log('\n--- Live Feed ---');
  r = await req('GET', '/api/events/stream?table=all');
  check('Stream data', r.d.data?.length > 0, r.d.data?.length + ' events');
  check('Event has ID', !!r.d.data?.[0]?.event_id, r.d.data?.[0]?.event_id?.slice(0, 36));

  // 13. System Health
  console.log('\n--- System Health ---');
  r = await req('GET', '/api/system');
  check('Services list', r.d.services?.length > 0, r.d.services?.length + ' services');
  const chService = r.d.services?.find(s => s.name?.toLowerCase().includes('clickhouse'));
  check('ClickHouse status', chService?.status === 'up' || chService?.status === 'healthy', chService?.status);

  console.log('\n===== RESULTS =====');
  console.log(`PASS: ${pass}  FAIL: ${fail}  TOTAL: ${pass + fail}`);
}

main().catch(e => console.error('FATAL:', e.message));
