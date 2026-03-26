const http = require('http');

function req(method, path, body) {
  return new Promise((resolve) => {
    const opts = {
      hostname: '0.0.0.0', port: 3001, path, method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      timeout: 15000,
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

async function main() {
  // 1. Check the 6 "warned" endpoints for actual data quality
  console.log('=== VERIFYING WARNED ENDPOINTS ===\n');

  // /api/metrics - check activeAlerts instead of alertCount
  let r = await req('GET', '/api/metrics');
  let d = JSON.parse(r.b);
  console.log(`1. /api/metrics:`);
  console.log(`   totalEvents: ${d.totalEvents}`);
  console.log(`   ingestRate: ${d.ingestRate}`);
  console.log(`   activeAlerts: ${d.activeAlerts}`);
  console.log(`   criticalAlertCount: ${d.criticalAlertCount}`);
  console.log(`   riskScore: ${d.riskScore}`);
  console.log(`   uptime: ${d.uptime}`);
  console.log(`   tableCounts: ${JSON.stringify(d.tableCounts).slice(0,150)}`);
  console.log(`   aiPipeline: ${JSON.stringify(d.aiPipeline).slice(0,150)}`);

  // /api/alerts - check total/critical/high/medium/low instead of summary
  r = await req('GET', '/api/alerts');
  d = JSON.parse(r.b);
  console.log(`\n2. /api/alerts:`);
  console.log(`   total: ${d.total}, critical: ${d.critical}, high: ${d.high}, medium: ${d.medium}, low: ${d.low}`);
  console.log(`   alerts[0]: ${d.alerts?.[0] ? JSON.stringify(d.alerts[0]).slice(0,200) : 'NONE'}`);

  // /api/events/search - check data instead of results
  r = await req('GET', '/api/events/search?q=ddos&limit=3');
  d = JSON.parse(r.b);
  console.log(`\n3. /api/events/search:`);
  console.log(`   total: ${d.total}, data count: ${d.data?.length}`);
  console.log(`   data[0]: ${d.data?.[0] ? JSON.stringify(d.data[0]).slice(0,200) : 'NONE'}`);

  // /api/events/stream - check data
  r = await req('GET', '/api/events/stream?table=security_events');
  d = JSON.parse(r.b);
  console.log(`\n4. /api/events/stream:`);
  console.log(`   data count: ${d.data?.length}`);
  console.log(`   data[0]: ${d.data?.[0] ? JSON.stringify(d.data[0]).slice(0,200) : 'NONE'}`);

  // /api/reports/ml - check response shape
  r = await req('GET', '/api/reports/ml');
  d = JSON.parse(r.b);
  console.log(`\n5. /api/reports/ml:`);
  console.log(`   keys: ${Object.keys(d).join(', ')}`);
  console.log(`   tpFpRatio: ${JSON.stringify(d.tpFpRatio).slice(0,200)}`);
  console.log(`   modelHealth: ${JSON.stringify(d.modelHealth).slice(0,200)}`);

  // /api/ai/leaderboard - check actual shape
  r = await req('GET', '/api/ai/leaderboard');
  d = JSON.parse(r.b);
  console.log(`\n6. /api/ai/leaderboard:`);
  console.log(`   keys: ${Object.keys(d).join(', ')}`);
  console.log(`   binary: ${JSON.stringify(d.binary).slice(0,200)}`);

  // === TEST FRONTEND PAGE RENDERING ===
  console.log('\n\n=== TESTING FRONTEND PAGE RENDERING ===\n');

  const pages = [
    '/dashboard',
    '/alerts',
    '/investigations',
    `/investigations/${('180e3a30-cd74-4534-b2f0-03ad4b405ae2')}`,
    '/search',
    '/threat-intel',
    '/evidence',
    '/chain-of-custody',
    '/explainability',
    '/system',
    '/settings',
    '/reports',
    '/ai-agents',
    '/live-feed',
    '/attack-graph',
    '/chat',
  ];

  for (const page of pages) {
    const res = await req('GET', page);
    const hasHtml = res.b.includes('<!DOCTYPE html') || res.b.includes('<html');
    const hasError = res.b.includes('Internal Server Error') || res.b.includes('Application error') || res.b.includes('500');
    const hasRedirect = res.s === 307 || res.s === 308 || res.s === 302;
    
    let status;
    if (hasRedirect) status = `REDIRECT(${res.s})`;
    else if (res.s === 200 && hasHtml && !hasError) status = 'OK';
    else if (res.s === 200 && hasError) status = 'RENDER ERROR';
    else status = `HTTP ${res.s}`;
    
    console.log(`  ${status === 'OK' || status.startsWith('REDIRECT') ? '✓' : '✗'} ${page} → ${status}`);
  }
}

main().catch(console.error);
