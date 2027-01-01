// Run with Playwright Core and a local Chromium installation.
const {chromium} = require('playwright-core');
const assert = require('node:assert/strict');
const {join} = require('node:path');
const {execFileSync} = require('node:child_process');

async function verify() {
  const output = process.env.OUTPUT_DIR || process.cwd();
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM});
  try {
    const viewport = {width:1440, height:1080};
    const context = await browser.newContext({viewport, recordVideo: process.env.RECORD ?
      {dir:output, size:viewport} : undefined});
    const page = await context.newPage();
    await page.goto('http://127.0.0.1:8790/');
    await page.waitForSelector('#digest:visible', {timeout:130000});
    assert.equal(await page.locator('button').count(), 4);
    for (let i=0; i<4; i++) {
      await page.locator('button').nth(i).click();
      assert.match(await page.locator('#citation').innerText(), /^raw_logs \/ [a-f0-9-]{36}$/);
      assert.match(await page.locator('#plan').innerText(), /block_ip · planned/);
      if (process.env.RECORD) {
        if (i===0) await page.screenshot({path:join(output,'replay.png'),fullPage:true});
        await page.waitForTimeout(8000);
      }
    }
    const download = page.waitForEvent('download');
    await page.locator('#download').click();
    const file = join(output,'incident.json');
    await (await download).saveAs(file);
    const digest = await page.locator('#digest').innerText();
    for (const row of JSON.parse(require("node:fs").readFileSync(file, "utf8"))) {
      assert.match(row.rules_digest, /^[a-f0-9]{64}$/);
      assert.ok(!row.evidence.case_review.missing.includes("allowlist_lookup"));
    }
    execFileSync('python3',['scripts/security/verify_chain_of_custody.py','--bundle',file,'--root',digest],{stdio:'inherit'});
    const story = page.waitForEvent('download');
    await page.locator('#story').click();
    const report = require('node:fs').readFileSync(await (await story).path(),'utf8');
    assert.ok(report.includes(digest));
    assert.equal(report.match(/raw_logs \/ /g)?.length, 4);
    await context.close();
    if (page.video()) await page.video().saveAs(join(output,'replay.webm'));
  } finally {
    await browser.close();
  }
}
verify().catch(error => {console.error(error); process.exitCode=1});
