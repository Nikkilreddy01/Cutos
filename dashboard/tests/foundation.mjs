// Exercise compiled Next.js handlers in separate processes against real Redis.
// The local HTTP bridge translates the REST command array to redis-cli.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { randomBytes, createHmac } from "node:crypto";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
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

  let offline = false, queries = 0;
  const statements = [];
  let dispatched = 0;
  const bridge = createServer(async (req, res) => {
    if (req.url === "/api/block-ip") {
      assert.equal(req.headers.authorization, "Bearer " + secret);
      dispatched++;
      return res.end(JSON.stringify({ success: true }));
    }
    if (req.url.startsWith("/?database=")) {
      let sql = "";
      for await (const chunk of req) sql += chunk;
      statements.push(sql);
      if (sql.includes("AS healthy, countIf")) return res.end(JSON.stringify({ data: [{ healthy: "10", affected: "4" }] }));
      if (sql.startsWith("SELECT toString(alert_id) AS event")) {
        return res.end(JSON.stringify({ data: [{ event: "00000000-0000-0000-0000-000000000001", score: 0.8 }] }));
      }
      if (sql.startsWith("INSERT INTO feedback_labels")) {
        const params = new URL(req.url, "http://localhost").searchParams;
        assert.equal(params.get("param_score"), "0.8");
        assert.equal(params.get("param_actor"), "test");
        assert.equal(params.get("param_label"), "false_positive");
        return res.end();
      }
      return res.end(JSON.stringify({ data: [{ cnt: "1", category: "fixture" }] }));
    }
    if (req.url === "/search") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const { query, table } = JSON.parse(body);
      if (query === "offline") res.statusCode = 503;
      return res.end(JSON.stringify({ results: [{ table }] }));
    }
    if (req.url === "/xai/status") {
      queries++;
      return res.end(JSON.stringify({ model_version: "fixture" }));
    }
    if (offline || req.headers.authorization !== "Bearer local-test") {
      return res.end(JSON.stringify({ error: "unavailable" }));
    }
    let body = "";
    for await (const chunk of req) body += chunk;
    const { stdout: result } = await promisify(execFile)("redis-cli", ["-s", socket, "--json", ...JSON.parse(body).map(String)]);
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
        CH_HOST: "127.0.0.1", CH_PORT: new URL(url).port, LANCEDB_URL: url,
        CUTOS_SOAR_EXECUTE: String(tenant === "response"), SECUREBANK_URL: url, CUTOS_RESPONSE_TOKEN: secret,
        CUTOS_SOAR_TRAFFIC: String(tenant === "response"), CUTOS_SOAR_LOW_RISK: "block_ip:192.0.2.12",
        CUTOS_OIDC_ISSUER: tenant === "response" ? "https://issuer.test" : "", AI_SERVICE_URL: url, REDIS_REST_URL: url, REDIS_REST_TOKEN: "local-test" },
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
  const cookie = (await login(a)).headers.get("set-cookie").split(";")[0];
  assert.match(cookie, /^cutos_session=/);
  function signed(role, lifetime = 600, tenant = "first", sub = "test") {
    const iat = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(JSON.stringify({ sub, tenant, issuer: tenant === "response" ? "https://issuer.test" : undefined, role, iat, exp: iat + lifetime })).toString("base64url");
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
        if (method !== "GET" && !["/api/similar-events", "/api/semantic-search", "/api/rules/test", "/api/preferences"].includes(route)) {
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
    const second = (await login(other)).headers.get("set-cookie").split(";")[0];
    for (const base of [a, b, other]) {
      const data = await (await request(base, "/api/ai/xai/freshness", base === other ? second : cookie)).json();
      assert.equal(data.modelVersion, "fixture");
    }
    assert.equal(queries, 2);
  });

  await t.test("hybrid fallback, fixed SQL and containment gates", async () => {
    const token = "/api/events/search?mode=token&q=";
    assert.equal((await request(a, token + "two%20words", cookie)).status, 400);
    assert.equal((await request(a, token + "Login", cookie)).status, 200);
    assert.ok(statements.slice(-2).every(sql => sql.includes("hasToken(message, {q:String})")));
    const path = "/api/events/search?mode=hybrid&table=security_events&q=";
    const result = await (await request(a, path + "login", cookie)).json();
    assert.equal(result.data[0].category, "fixture");
    assert.equal(result.semantic.results[0].table, "historical_incidents");
    const fallback = await (await request(a, path + "offline", cookie)).json();
    assert.equal(fallback.total, 1);
    assert.equal(fallback.semantic.available, false);
    assert.equal((await request(a, path + "login&severity=3", cookie)).status, 400);
    assert.equal((await request(a, "/api/semantic-search?q=a&table=private", cookie)).status, 400);
    const post = (route, data) => request(a, route, signed("analyst"), "POST", data);
    const investigation = "/api/investigations/00000000-0000-0000-0000-000000000002";
    assert.equal((await post(investigation, { label: "unexpected" })).status, 400);
    assert.equal((await post(investigation, { label: "false_positive", actor: "fake", score: 0 })).status, 200);
    assert.match(statements.at(-1), /^INSERT INTO feedback_labels/);
    const chat = message => post("/api/ai/chat", { message }).then(r => r.json());
    const answer = await chat("Top threats");
    assert.equal(answer.sql, statements.at(-1));
    assert.equal(answer.rows, 1);
    const before = statements.length;
    assert.equal((await chat("Top threats; DROP TABLE x")).available, false);
    assert.equal(statements.length, before);
    assert.equal((await post("/api/block-ip", { ip: "10.0.0.1", approved: true })).status, 403);
    assert.equal((await post("/api/block-user", { username: "root" })).status, 403);
    const plan = await post("/api/soar/playbooks", { playbook_id: "contain-malicious-ip",
      context: { ip: "10.0.0.1" }, dry_run: false, approved: true });
    assert.equal((await plan.json()).mode, "dry_run");
  });

  await t.test("dual approval binds the incident and consumes once across replicas", async () => {
    const [left, right] = await Promise.all([replica("response"), replica("response")]);
    const id = "00000000-0000-0000-0000-000000000003";
    const first = signed("analyst", 600, "response", "oidc:one");
    const second = signed("analyst", 600, "response", "oidc:two");
    const act = (server, who, incident = id, ip = "192.0.2.12") =>
      request(server, "/api/block-ip", who, "POST", { ip, approved: true, dry_run: false,
        investigation_id: incident, reason: "reviewed" });
    assert.equal((await act(left, first)).status, 403);
    assert.equal((await act(right, first)).status, 403);
    assert.equal((await act(right, second, id.replace(/3$/, "4"))).status, 403);
    assert.equal((await act(right, second, id, "10.0.0.1")).status, 403);
    assert.equal(dispatched, 0);
    const responses = await Promise.all([act(left, second), act(right, second)]);
    assert.deepEqual(responses.map(r => r.status).sort(), [200, 403]);
    assert.equal(dispatched, 1);
    const play = async (server, who) => {
      const res = await request(server, "/api/soar/playbooks", who, "POST", {
        playbook_id: "contain-malicious-ip", approved: true, dry_run: false,
        context: { ip: "192.0.2.12", investigation_id: id, reason: "different action" } });
      return (await res.json()).steps[0].status;
    };
    assert.equal(await play(left, first), "blocked_awaiting_approval");
    assert.equal(await play(right, second), "executed");
    assert.equal(dispatched, 2);
  });

  await t.test("one atomic login budget across replicas", async () => {
    const peers = await Promise.all([replica("budget"), replica("budget")]);
    const results = await Promise.all(Array.from({ length: 12 }, (_, i) => login(peers[i % 2])));
    assert.equal(results.filter(r => r.status === 429).length, 2);
    assert.equal((await login(other)).status, 200);
    offline = true;
    assert.equal((await login(a)).status, 503);
    const fallback = await replica("first");
    assert.equal((await (await request(fallback, "/api/ai/xai/freshness", cookie)).json()).modelVersion, "fixture");
    assert.equal(queries, 3);
    assert.equal((await request(b, "/api/health")).status, 200);
  });
});
