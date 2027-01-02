// Exercise compiled Next.js handlers in separate processes against real Redis.
// The local HTTP bridge translates the REST command array to redis-cli.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { randomBytes, createHmac } from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { readdirSync, readFileSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { once } from "node:events";

const listen = async server => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
};

test("dashboard foundation", { timeout: 60000 }, async t => {
  const dir = mkdtempSync("/tmp/cutos-test-");
  const socket = dir + "/redis.sock";
  const redis = spawn("redis-server", ["--port", "0", "--unixsocket", socket, "--save", "", "--dir", dir]);
  t.after(async () => {
    if (redis.exitCode === null && redis.kill()) await once(redis, "exit");
    rmSync(dir, { recursive: true, force: true });
  });
  for (let i = 0; i < 100 && !existsSync(socket); i++) await delay(25);
  assert.ok(existsSync(socket));
  // Warm up the CLI outside the rate limiter's 500 ms request budget.
  assert.equal(execFileSync("redis-cli", ["-s", socket, "PING"], {encoding:"utf8"}).trim(), "PONG");

  let offline = false, queries = 0;
  const bridge = createServer(async (req, res) => {
    if (req.url === "/xai/status") {
      queries++;
      return res.end(JSON.stringify({ model_version: "fixture" }));
    }
    if (offline || req.headers.authorization !== "Bearer local-test") {
      return res.end(JSON.stringify({ error: "unavailable" }));
    }
    let body = "";
    for await (const chunk of req) body += chunk;
    const result = execFileSync("redis-cli", ["-s", socket, "--json", ...JSON.parse(body).map(String)]);
    res.end(JSON.stringify({ result: JSON.parse(result) }));
  });
  const url = "http://127.0.0.1:" + await listen(bridge);
  t.after(() => bridge.close());
  const secret = randomBytes(32).toString("hex");
  const credentials = { username: "reader", password: randomBytes(20).toString("hex") };

  async function replica(tenant) {
    const reservation = createServer();
    const port = await listen(reservation);
    reservation.close();
    const base = "http://127.0.0.1:" + port;
    const child = spawn(process.execPath, [".next/standalone/server.js"], {
      env: { ...process.env, PORT: String(port), HOSTNAME: "127.0.0.1",
        CUTOS_AUTH_USER: credentials.username, CUTOS_AUTH_PASS: credentials.password,
        CUTOS_AUTH_SECRET: secret, CUTOS_AUTH_ROLE: "auditor", CUTOS_TENANT_ID: tenant,
        AI_SERVICE_URL: url, REDIS_REST_URL: url, REDIS_REST_TOKEN: "local-test" },
      stdio: ["ignore", "ignore", "inherit"],
    });
    t.after(() => child.kill());
    for (let i = 0; i < 200; i++) {
      if (await fetch(base + "/api/health").then(r => r.status === 200, () => false)) return base;
      await delay(50);
    }
    assert.fail("dashboard did not start");
  }
  const [a, b, other] = await Promise.all(["first", "first", "second"].map(replica));
  function request(host, path, cookie = "", method = "GET", data = {}) {
    return fetch(host + path, { method, headers: { cookie, "Content-Type": "application/json" },
      body: method === "POST" ? JSON.stringify(data) : undefined, redirect: "manual" });
  }
  const login = base => request(base, "/api/auth", "", "POST", credentials);
  async function loginCookie(host) {
    const response = await login(host);
    assert.equal(response.status, 200, "login should succeed before reading its cookie");
    const value = response.headers.get("set-cookie");
    assert.ok(value, "login succeeded without a session cookie");
    return value.split(";")[0];
  }
  const cookie = await loginCookie(a);
  assert.match(cookie, /^cutos_session=/);
  function signed(role, lifetime = 600) {
    const iat = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({ sub: "test", tenant: "first", role, iat, exp: iat + lifetime })).toString("base64url");
    return "cutos_session=" + payload + "." + createHmac("sha256", secret).update(payload).digest("base64url");
  }

  await t.test("all protected route methods reject anonymous requests", async () => {
    const root = "src/app/api";
    for (const file of readdirSync(root, { recursive: true })) {
      if (!file.endsWith("/route.ts") || ["health/route.ts", "auth/route.ts"].includes(file)) continue;
      const route = "/api/" + file.replace("/route.ts", "").replace("[id]", "test");
      const source = readFileSync(root + "/" + file, "utf8");
      const methods = [...source.matchAll(/export async function (GET|POST|PUT|PATCH|DELETE)\(/g)];
      assert.ok(methods.length, file);
      for (const [, method] of methods) {
        assert.equal((await request(a, route, "", method)).status, 401, method + " " + route);
        if (method !== "GET" && !["/api/similar-events", "/api/semantic-search"].includes(route)) {
          assert.equal((await request(a, route, cookie, method)).status, 403, route);
        }
      }
    }
  });

  await t.test("login, page middleware, migration and role checks", async () => {
    assert.equal((await request(a, "/login")).status, 200);
    assert.equal((await request(b, "/dashboard", cookie)).status, 200);
    assert.equal((await request(b, "/dashboard", cookie + "invalid")).status, 307);
    const route = "/api/soar/playbooks";
    for (const bad of [signed("unknown"), signed("admin", 0), cookie + "invalid"]) {
      assert.equal((await request(a, route, bad)).status, 401);
    }
    assert.equal((await request(b, route, cookie.replace("cutos_", "clif_"))).status, 200);
    for (const role of ["admin", "analyst"]) {
      assert.equal((await request(a, "/api/ai/chat", signed(role), "POST")).status, 200);
    }
  });

  await t.test("cache crosses replicas and separates tenants", async () => {
    assert.equal((await request(other, "/api/ai/xai/freshness", cookie)).status, 401);
    const second = await loginCookie(other);
    for (const base of [a, b, other]) {
      const data = await (await request(base, "/api/ai/xai/freshness", base === other ? second : cookie)).json();
      assert.equal(data.modelVersion, "fixture");
    }
    assert.equal(queries, 2);
  });

  await t.test("one atomic login budget across replicas", async () => {
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) => login(i % 2 ? a : b)));
    assert.equal(results.filter(r => r.status === 429).length, 3);
    assert.equal((await login(other)).status, 200);
    offline = true;
    assert.equal((await login(a)).status, 503);
    const fallback = await replica("first");
    assert.equal((await (await request(fallback, "/api/ai/xai/freshness", cookie)).json()).modelVersion, "fixture");
    assert.equal(queries, 3);
    assert.equal((await request(b, "/api/health")).status, 200);
  });
});
