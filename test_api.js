const http = require('http');

function testEndpoint(method, path, body) {
  return new Promise((resolve) => {
    const opts = {
      hostname: '127.0.0.1',
      port: 3001,
      path,
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      timeout: 15000,
    };
    const req = http.request(opts, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        resolve({ status: res.statusCode, body: data.slice(0, 800) });
      });
    });
    req.on('error', (e) => resolve({ status: 0, body: e.message }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: 'TIMEOUT' }); });
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}

async function main() {
  const alertId = '298b8b20-510d-5913-9a7c-a96d099cf644';

  console.log('=== 1. CREATE INVESTIGATION ===');
  const inv = await testEndpoint('POST', '/api/investigations/create', { alertIds: [alertId] });
  console.log(`  Status: ${inv.status}`);
  console.log(`  Body: ${inv.body}`);

  console.log('\n=== 2. CHAIN OF CUSTODY ===');
  const coc = await testEndpoint('GET', `/api/evidence/chain`);
  console.log(`  Status: ${coc.status}`);
  console.log(`  Body: ${coc.body}`);

  console.log('\n=== 3. XAI STATUS ===');
  const xai = await testEndpoint('GET', `/api/ai/xai`);
  console.log(`  Status: ${xai.status}`);
  console.log(`  Body: ${xai.body}`);

  console.log('\n=== 4. THREAT INTEL ===');
  const ti = await testEndpoint('GET', '/api/threat-intel');
  console.log(`  Status: ${ti.status}`);
  console.log(`  Body: ${ti.body.slice(0, 300)}`);

  console.log('\n=== 5. REPORTS ===');
  const rep = await testEndpoint('GET', '/api/reports');
  console.log(`  Status: ${rep.status}`);
  console.log(`  Body: ${rep.body.slice(0, 300)}`);

  console.log('\n=== 6. SIMILAR EVENTS ===');
  const sim = await testEndpoint('POST', '/api/similar-events', { event_id: alertId, text: 'DDoS attack', limit: 3 });
  console.log(`  Status: ${sim.status}`);
  console.log(`  Body: ${sim.body.slice(0, 300)}`);

  console.log('\nDone.');
}

main();
