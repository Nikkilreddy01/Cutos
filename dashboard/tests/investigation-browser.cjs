// Run from dashboard/ after building with a synthetic local DB and Next standalone static assets.
const assert = require("node:assert/strict");
assert.match(process.env.TEST_INVESTIGATION || "", /^[0-9a-f-]{36}$/i);
const { chromium } = require("playwright-core"),
  { spawn } = require("node:child_process"),
  crypto = require("node:crypto"),
  fs = require("node:fs");
const { setTimeout: delay } = require("node:timers/promises");
(async () => {
  const password = crypto.randomBytes(28).toString("hex");
  const url = "http://127.0.0.1:18116";
  const server = spawn(process.execPath, [".next/standalone/server.js"], {
    env: {
      ...process.env,
      PORT: "18116",
      HOSTNAME: "127.0.0.1",
      CH_HOST: "127.0.0.1",
      CH_PORT: process.env.TEST_CH_PORT || "18126",
      CUTOS_SOAR_DEMO_EXECUTION: "false",
      CUTOS_AUTH_USER: "tester",
      CUTOS_AUTH_PASS: password,
      CUTOS_AUTH_SECRET: crypto.randomBytes(32).toString("hex"),
    },
    stdio: ["ignore", "ignore", "inherit"],
  });
  let browser;
  try {
    browser = await chromium.launch({
      executablePath: process.env.CHROMIUM,
      headless: true,
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1080 },
    });
    page.setDefaultTimeout(6500);
    page.on("pageerror", (e) => console.error(e.message.slice(0, 180)));
    page.on("response", (r) => {
      if (r.status() >= 400) console.log(r.status(), r.url().slice(0, 90));
    });
    for (let i = 0; i < 50; i++) {
      try {
        await fetch(url + "/api/health");
        break;
      } catch {
        await delay(100);
      }
    }
    await page.goto(url + "/login");
    await page.locator("#username").fill("tester");
    await page.locator("#password").fill(password);
    await page.locator("button[type=submit]").click();
    await page.waitForURL("**/dashboard");
    await page.goto(url + "/search");
    await page
      .getByPlaceholder("Search events by keyword...")
      .fill("Failed password");
    await page.getByRole("button", { name: "Search", exact: true }).click();
    await page
      .getByText(/Failed password for root/)
      .first()
      .waitFor();
    await page.goto(url + "/investigations/" + process.env.TEST_INVESTIGATION);
    await page.getByText("Review containment").click();
    await page.getByRole("button", { name: "Preview", exact: true }).click();
    await page
      .getByText(/Preview only|traffic share/)
      .first()
      .waitFor();
    await page.getByRole("tab", { name: "XAI" }).click();
    await page.getByText(/Set one model input/).waitFor();
    const sel = page.locator("section select");
    await sel.last().selectOption({ index: 1 });
    assert.match(
      await page
        .getByText(/LightGBM score/)
        .first()
        .innerText(),
      /score [0-9.]+ → [0-9.]+/,
    );
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Download Report" }).click();
    const file = await (await download).path();
    assert.ok(
      fs.readFileSync(file, "utf8").includes(process.env.TEST_INVESTIGATION),
    );
  } catch (e) {
    console.error(e.message);
    process.exitCode = 1;
  } finally {
    await browser?.close();
    server.kill();
  }
})();
