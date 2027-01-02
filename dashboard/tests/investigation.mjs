import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { once } from "node:events";

const listen = async (server) => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
};

test(
  "analyst data and safe response previews",
  { timeout: 30000 },
  async (t) => {
    let offline = false,
      dispatches = 0;
    const sql = [];
    const candidate =
      process.env.TEST_EVENT_ID || "25e5d43f-0305-546a-a26b-743b17416d60";
    const fixture = createServer(async (req, res) => {
      const url = new URL(req.url, "http://localhost");
      if (url.pathname === "/search") {
        assert.equal(url.searchParams.get("table"), "attack_embeddings");
        assert.equal(url.searchParams.get("limit"), "50");
        if (offline) {
          res.writeHead(503);
          return res.end();
        }
        return res.end(
          JSON.stringify({
            results: [{ attack_id: candidate }, { attack_id: "invalid" }],
          }),
        );
      }
      if (url.pathname !== "/") {
        dispatches++;
        res.writeHead(500);
        return res.end();
      }
      let statement = "";
      for await (const chunk of req) statement += chunk;
      sql.push([statement, url.searchParams]);
      if (process.env.TEST_CH_PORT) {
        // Optional integration with a disposable local database, never a deployment.
        const response = await fetch(
          "http://127.0.0.1:" + Number(process.env.TEST_CH_PORT) + req.url,
          { method: "POST", body: statement },
        );
        res.writeHead(response.status);
        return res.end(await response.text());
      }
      const data = statement.includes("count() AS cnt")
        ? [{ cnt: "1" }]
        : statement.includes("AS allowed")
          ? [{ total: "100", allowed: "0", affected: "40" }]
          : statement.includes("raw_logs")
            ? [{ event_id: candidate }]
            : [];
      res.end(JSON.stringify({ data, rows: data.length }));
    });
    const dbPort = await listen(fixture);
    t.after(() => fixture.close());
    const db = "http://127.0.0.1:" + dbPort;
    const reservation = createServer();
    const port = await listen(reservation);
    reservation.close();
    const base = "http://127.0.0.1:" + port;
    const password = randomBytes(24).toString("hex");
    const server = spawn(process.execPath, [".next/standalone/server.js"], {
      stdio: ["ignore", "ignore", "inherit"],
      env: {
        ...process.env,
        PORT: String(port),
        HOSTNAME: "127.0.0.1",
        CUTOS_AUTH_USER: "tester",
        CUTOS_AUTH_PASS: password,
        CUTOS_AUTH_ROLE: "analyst",
        CUTOS_AUTH_SECRET: randomBytes(32).toString("hex"),
        CH_HOST: "127.0.0.1",
        CH_PORT: String(dbPort),
        CH_DB: "clif_logs",
        LANCEDB_URL: db,
        SECUREBANK_URL: db,
        SOAR_WEBHOOK_URL: db + "/notification",
        CUTOS_SOAR_DEMO_EXECUTION: "false",
      },
    });
    t.after(() => server.kill());
    for (let i = 0; i < 150; i++) {
      try {
        await fetch(base + "/api/health");
        break;
      } catch {
        await delay(50);
      }
    }
    let cookie = "";
    async function api(path, body) {
      const response = await fetch(base + "/api/" + path, {
        method: body ? "POST" : "GET",
        headers: { cookie, "Content-Type": "application/json" },
        body: body ? JSON.stringify(body) : undefined,
      });
      assert.equal(response.status, 200, path);
      if (path === "auth")
        cookie = response.headers.get("set-cookie").split(";")[0];
      return response.json();
    }
    await api("auth", { username: "tester", password });
    await t.test(
      "merge bounded IDs, recheck filters, fall back to text",
      async () => {
        const result = await api(
          "events/search?q=absentkeyword&mode=hybrid&from=2000-01-01",
        );
        assert.equal(result.degraded, false);
        assert.equal(result.data[0].event_id, candidate);
        assert.equal(sql.length, 2);
        for (const [statement, params] of sql) {
          assert.equal(params.get("param_candidates"), candidate);
          assert.match(statement, / OR has.*\) AND timestamp >=/);
        }
        offline = true;
        const fallback = await api("events/search?q=inventory&mode=hybrid");
        assert.equal(fallback.degraded, true);
        assert.ok(!sql.at(-1)[1].has("param_candidates"));
      },
    );
    await t.test("fixed read-only plans and empty evidence", async () => {
      const before = sql.length;
      const help = await api("ai/chat", { message: "unsupported request" });
      assert.equal(help.sql, undefined);
      assert.equal(sql.length, before);
      for (const message of ["show alerts", "verdicts", "triage scores"]) {
        const result = await api("ai/chat", {
          message: message + "; DROP TABLE example",
        });
        assert.equal(result.sql, sql.at(-1)[0]);
        assert.doesNotMatch(result.sql, /DROP/);
        assert.match(result.sql, /LIMIT 10$/);
        assert.equal(result.rowCount, result.data.length);
        if (!result.rowCount) assert.match(result.response, /Unverified/);
        assert.ok(result.elapsedMs >= 0);
      }
    });
    await t.test(
      "no dispatch through direct or playbook routes by default",
      async () => {
        const attempt = { approved: true, dry_run: false };
        for (const [route, body] of [
          ["block-ip", { ip: "127.0.0.1" }],
          ["block-user", { username: "admin" }],
          [
            "soar/playbooks",
            {
              playbook_id: "contain-malicious-ip",
              context: { ip: "192.0.2.1", webhook_url: db + "/untrusted" },
            },
          ],
        ]) {
          const result = await api(route, { ...attempt, ...body });
          assert.equal(result.mode, "dry_run");
          assert.equal(result.impact.blocked, true);
        }
        assert.equal(dispatches, 0);
      },
    );
  },
);
