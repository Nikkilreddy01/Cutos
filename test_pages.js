const http = require('http');

const pages = [
  '/dashboard', '/alerts', '/investigations', '/search',
  '/threat-intel', '/evidence', '/explainability', '/system',
  '/settings', '/reports', '/ai-agents', '/live-feed',
  '/attack-graph', '/chat',
  '/investigations/180e3a30-cd74-4534-b2f0-03ad4b405ae2',
];

let idx = 0;
function testNext() {
  if (idx >= pages.length) return;
  const p = pages[idx++];
  http.get('http://0.0.0.0:3001' + p, (res) => {
    let d = '';
    res.on('data', (c) => d += c);
    res.on('end', () => {
      // Check for real Next.js 404 page (has the "children":"404" pattern)
      const is404 = d.includes('"children":"404"');
      const size = d.length;
      const ok = res.statusCode === 200 && !is404 && size > 5000;
      const icon = ok ? 'OK' : 'FAIL';
      console.log(`${icon} [${res.statusCode}] ${p} (${size} bytes)${is404 ? ' NOT-FOUND' : ''}`);
      testNext();
    });
  });
}
testNext();
