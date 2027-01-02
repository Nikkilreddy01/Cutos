// Exercise the compiled dashboard. Only local fixtures can receive containment requests.
const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { spawn } = require("node:child_process");
const { createServer } = require("node:http");
const { once } = require("node:events");
const { cpSync } = require("node:fs");
const { resolve } = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

async function verify() {
  const calls = [];
  const fixture = createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/api/block-ip") calls.push(req.url);
    if (req.url === "/search") return res.end(JSON.stringify({ results: [{ title: "Prior incident" }] }));
    res.end(JSON.stringify({ data: [{ raw: "fixture alert", cnt: "1", severity: 3 }] }));
  });
  const port = await listen(fixture);
  let browser, server;
  try {
    const reservation = createServer();
    const web = await listen(reservation);
    reservation.close();
    const base = "http://127.0.0.1:" + web;
    const mock = "http://127.0.0.1:" + port;
    const password = randomUUID();
    cpSync(".next/static", ".next/standalone/.next/static", { recursive: true });
    server = spawn(process.execPath, [".next/standalone/server.js"], {
      env: { PATH: process.env.PATH, PORT: String(web), HOSTNAME: "127.0.0.1",
        CH_HOST: "127.0.0.1", CH_PORT: String(port), LANCEDB_URL: mock,
        CUTOS_AUTH_USER: "test", CUTOS_AUTH_PASS: password, CUTOS_AUTH_SECRET: randomUUID(),
        CUTOS_AUTH_ROLE: "analyst", SECUREBANK_URL: mock, CUTOS_RESPONSE_TOKEN: randomUUID(), CUTOS_SOAR_EXECUTE: "true",
        CUTOS_SOAR_LOW_RISK: "block_ip:192.0.2.12", SIGMA_RULES_DIR: resolve("../agents/hunter/sigma/rules") },
      stdio: ["ignore", "ignore", "inherit"],
    });
    for (let i = 0; i < 100; i++) {
      if (await fetch(base + "/api/health").then(r => r.ok, () => false)) break;
      await delay(100);
    }
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
    const page = await browser.newPage();
    page.setDefaultTimeout(15000);
    await page.goto(base + "/login");
    await page.fill("#username", "test");
    await page.fill("#password", password);
    await page.click("button[type=submit]");
    await page.waitForURL("**/dashboard");
    await page.goto(base + "/search");
    await page.getByRole("tab", { name: "Hybrid" }).click();
    const field = page.getByPlaceholder("Search events by keyword...");
    await field.fill("login");
    await field.press("Enter");
    await page.getByText("fixture alert", { exact: true }).waitFor();
    await page.getByText(/Prior incident/).waitFor();
    const investigation = await page.goto(base + "/investigations");
    assert.equal(investigation.status(), 200);
    assert.equal(new URL(page.url()).pathname, "/investigations");
    const timestamp = new Date().toISOString();
    for (const cited of [true, false]) {
      const id = randomUUID();
      await page.route("**/api/investigations/" + id, route => route.fulfill({ json: {
        investigation: { investigation_id: id, alert_id: randomUUID(), severity: "high", status: "completed",
          finding_type: "Fixture", hostname: "test", started_at: timestamp, recommended_action: "Review owner",
          confidence: 0.6, trigger_score: 0.5, mitre_tactics: [], mitre_techniques: [], correlated_events: [] },
        verification: null, evidence: {}, attack_graph: null, triage: null, security_event: null,
        timeline: [{ source: "triage", timestamp, label: "Flagged fixture" }],
        raw_log: cited ? { event_id: id, timestamp, anchor_batch_hash: "a".repeat(64),
          message: "sample\n# injected heading" } : null,
      } }));
      await page.goto(base + "/investigations/" + id);
      await page.route("**/api/investigations/" + id, route => {
        if (route.request().method() !== "POST") return route.fallback();
        assert.deepEqual(route.request().postDataJSON(), { label: "false_positive" });
        return route.fulfill({ json: { label: "false_positive" } });
      });
      await page.getByRole("button", { name: /^false positive$/i }).click();
      await page.getByText("Recorded false positive").waitFor();
      const [download] = await Promise.all([page.waitForEvent("download"),
        page.getByRole("button", { name: "Download Markdown" }).click()]);
      assert.ok(download.suggestedFilename().endsWith(".md"));
      const content = require("node:fs").readFileSync(await download.path(), "utf8");
      assert.ok(content.includes("Flagged fixture") && content.includes("Review owner"));
      assert.ok(content.includes(cited ? "raw_logs / " + id : "Unverified — no source rows"));
      assert.ok(content.includes(cited ? "a".repeat(64) : "Unverified — hash unavailable"));
      assert.ok(!content.includes("\n# injected heading"));
    }
    for (const [ip, approved, expected] of [["192.0.2.12", false, "blocked_awaiting_approval"],
        ["10.0.0.1", true, "blocked_awaiting_approval"], ["192.0.2.12", true, "executed"]]) {
      const result = await page.request.post(base + "/api/soar/playbooks", { data: {
        playbook_id: "contain-malicious-ip", context: { ip }, approved, dry_run: false,
      } });
      assert.equal((await result.json()).steps[0].status, expected);
    }
    assert.deepEqual(calls, ["/api/block-ip"]);
    const report = await (await page.request.get(base + "/api/compliance")).json();
    assert.ok(report.frameworks.soc2.controls_covered > 0);
    console.log("Dashboard login, hybrid search, investigation page, containment and compliance passed");
  } finally {
    await browser?.close();
    server?.kill();
    fixture.close();
  }
}
verify().catch(err => { console.error(err); process.exitCode = 1; });
