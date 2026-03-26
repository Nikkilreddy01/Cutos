const http = require('http');

function req(method, path, body, timeout = 15000) {
  return new Promise((resolve) => {
    const opts = {
      hostname: '0.0.0.0', port: 3001, path, method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      timeout,
    };
    const r = http.request(opts, (res) => {
      let d = '';
      res.on('data', (c) => d += c);
      res.on('end', () => resolve({ s: res.statusCode, b: d }));
    });
    r.on('error', (e) => resolve({ s: 0, b: e.message }));
    r.on('timeout', () => { r.destroy(); resolve({ s: 0, b: 'TIMEOUT' }); });
    if (body) r.write(JSON.stringify(body));
    r.end();
  });
}

function summary(res, checks) {
  const ok = res.s >= 200 && res.s < 300;
  let data;
  try { data = JSON.parse(res.b); } catch { data = null; }
  const details = [];
  if (checks && data) {
    for (const [key, desc] of Object.entries(checks)) {
      const keys = key.split('.');
      let val = data;
      for (const k of keys) val = val?.[k];
      if (val !== undefined && val !== null && val !== '' && !(Array.isArray(val) && val.length === 0)) {
        details.push(`${desc}: OK`);
      } else {
        details.push(`${desc}: MISSING/EMPTY`);
      }
    }
  }
  return { ok, status: res.s, details, dataKeys: data ? Object.keys(data) : [], snippet: res.b.slice(0, 200) };
}

async function main() {
  const alertId = '298b8b20-510d-5913-9a7c-a96d099cf644';
  const invId = '180e3a30-cd74-4534-b2f0-03ad4b405ae2';
  let pass = 0, fail = 0, warn = 0;

  const tests = [
    // === CORE ===
    ['GET', '/api/metrics', null, { 'totalEvents': 'totalEvents', 'ingestRate': 'ingestRate', 'alertCount': 'alertCount' }],
    ['GET', '/api/alerts', null, { 'alerts': 'alerts array', 'summary': 'severity summary' }],
    ['GET', '/api/system', null, { 'services': 'services health' }],
    ['GET', '/api/lancedb', null, { 'status': 'LanceDB status' }],

    // === SEARCH ===
    ['POST', '/api/semantic-search', { query: 'DDoS attack', limit: 3 }, { 'results': 'search results' }],
    ['POST', '/api/similar-events', { event_id: alertId, limit: 3 }, { 'event_id': 'event_id' }],
    ['GET', '/api/events/search?q=attack&limit=5', null, { 'results': 'search results' }],
    ['GET', '/api/events/stream?table=all', null, { 'events': 'live events' }],

    // === INVESTIGATIONS ===
    ['GET', '/api/investigations', null, { 'investigations': 'investigation list' }],
    ['GET', `/api/investigations/${invId}`, null, { 'investigation': 'investigation detail' }],
    ['GET', '/api/ai/investigations/list', null, { 'investigations': 'AI investigation list' }],
    ['GET', `/api/ai/investigations/${invId}`, null, { 'investigation_id': 'investigation_id' }],
    ['POST', '/api/investigations/create', { alertIds: [alertId] }, { 'investigation_id': 'new investigation_id' }],

    // === EVIDENCE ===
    ['GET', '/api/evidence/chain', null, { 'batches': 'evidence batches', 'summary': 'chain summary' }],

    // === REPORTS ===
    ['GET', '/api/reports', null, { 'summary': 'report summary', 'eventsByTable': 'events by table' }],
    ['GET', '/api/reports/ml', null, { 'tpCount': 'TP count' }],
    ['GET', '/api/reports/sigma', null, {}],
    ['GET', '/api/reports/history', null, {}],
    ['GET', '/api/reports/download?type=incident&format=json', null, {}],

    // === THREAT INTEL ===
    ['GET', '/api/threat-intel', null, { 'iocs': 'IOC list' }],

    // === AI AGENTS ===
    ['GET', '/api/ai/agents', null, { 'agents': 'agent health' }],
    ['GET', '/api/ai/classify', null, {}],
    ['GET', '/api/ai/leaderboard', null, { 'models': 'model leaderboard' }],

    // === XAI ===
    ['GET', '/api/ai/xai', null, { 'available': 'XAI available', 'globalFeatures': 'global features' }],
    ['GET', '/api/ai/xai/radar', null, {}],
    ['GET', '/api/ai/xai/interactions', null, {}],
    ['GET', '/api/ai/xai/boundary', null, {}],
    ['GET', '/api/ai/xai/drift', null, {}],
    ['GET', '/api/ai/xai/fairness', null, {}],
    ['GET', '/api/ai/xai/freshness', null, {}],
  ];

  for (const [method, path, body, checks] of tests) {
    const res = await req(method, path, body);
    const r = summary(res, checks);
    const icon = r.ok ? '✓' : '✗';
    const failedChecks = r.details.filter(d => d.includes('MISSING'));
    
    if (!r.ok) {
      fail++;
      console.log(`${icon} [${r.status}] ${method} ${path}`);
      console.log(`  Error: ${r.snippet}`);
    } else if (failedChecks.length > 0) {
      warn++;
      console.log(`~ [${r.status}] ${method} ${path}`);
      console.log(`  Keys: ${r.dataKeys.join(', ')}`);
      failedChecks.forEach(f => console.log(`  WARN: ${f}`));
    } else {
      pass++;
      console.log(`${icon} [${r.status}] ${method} ${path}`);
      if (r.details.length > 0) console.log(`  ${r.details.join(' | ')}`);
    }
  }

  console.log(`\n========== RESULTS ==========`);
  console.log(`PASS: ${pass}  WARN: ${warn}  FAIL: ${fail}  TOTAL: ${pass+warn+fail}`);
}

main().catch(console.error);
