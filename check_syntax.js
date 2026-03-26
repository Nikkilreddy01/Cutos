const fs = require('fs');
const src = fs.readFileSync('/opt/clif/dashboard/src/app/ai-agents/page.tsx', 'utf8');
const lines = src.split('\n');
console.log('Total lines:', lines.length);

// Check for BOM
if (src.charCodeAt(0) === 0xFEFF) console.log('WARNING: BOM detected!');

// Check for odd quotes per line
for (let i = 0; i < lines.length; i++) {
  const dq = (lines[i].match(/"/g) || []).length;
  if (dq % 2 !== 0) {
    console.log('ODD DOUBLE QUOTES line', i+1, ':', lines[i].substring(0,120));
  }
}

// Count brace depth from function AIAgentsPage to return
let braceDepth = 0;
let funcFound = false;
for (let i = 0; i < lines.length; i++) {
  const line = lines[i];
  if (line.includes('function AIAgentsPage')) { funcFound = true; }
  if (!funcFound) continue;
  for (const ch of line) {
    if (ch === '{') braceDepth++;
    if (ch === '}') braceDepth--;
  }
  if (braceDepth <= 0 && funcFound && i > 10) {
    console.log('FUNC CLOSED at line', i+1, 'depth:', braceDepth, ':', line.substring(0,80));
    break;
  }
  if (line.trim().startsWith('return (')) {
    console.log('return at line', i+1, 'braceDepth:', braceDepth);
  }
}

// Show lines 95-105
console.log('\n--- Lines 95-105 ---');
for (let i = 94; i < Math.min(105, lines.length); i++) {
  console.log((i+1) + ': ' + lines[i]);
}

// Check for non-ASCII invisible chars
for (let i = 0; i < lines.length; i++) {
  for (let j = 0; j < lines[i].length; j++) {
    const c = lines[i].charCodeAt(j);
    if (c < 32 && c !== 9) {
      console.log('CONTROL CHAR at line', i+1, 'col', j+1, 'code:', c);
    }
    if (c === 0x200B || c === 0x200C || c === 0x200D || c === 0xFEFF || c === 0x00A0) {
      console.log('INVISIBLE CHAR at line', i+1, 'col', j+1, 'code:', c.toString(16));
    }
  }
}
