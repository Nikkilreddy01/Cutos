// Exercise production login with an ephemeral HTTPS issuer and fresh signing keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateKeyPairSync,
  randomBytes,
  sign,
  createHash,
} from "node:crypto";
import { createServer } from "node:https";
import { createServer as reserve } from "node:net";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";

test(
  "OIDC code flow requires signed MFA, tenant and mapped groups",
  { timeout: 40000 },
  async (t) => {
    const dir = mkdtempSync("/tmp/cutos-oidc-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const key = dir + "/key.pem",
      cert = dir + "/cert.pem";
    writeFileSync(
      dir + "/cfg",
      "[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n",
    );
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-config",
        dir + "/cfg",
        "-keyout",
        key,
        "-out",
        cert,
        "-subj",
        "/CN=127.0.0.1",
      ],
      { stdio: "ignore" },
    );
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
    });
    const encode = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
    const app = reserve().listen(0, "127.0.0.1");
    await once(app, "listening");
    const port = app.address().port;
    app.close();
    const local = "http://127.0.0.1:" + port;
    let params, extra;
    const provider = createServer(
      { cert: readFileSync(cert), key: readFileSync(key) },
      async (req, res) => {
        res.setHeader("Content-Type", "application/json");
        if (req.url === "/.well-known/openid-configuration")
          return res.end(
            JSON.stringify({
              issuer,
              authorization_endpoint: issuer + "/authorize",
              token_endpoint: issuer + "/token",
              jwks_uri: issuer + "/keys",
              id_token_signing_alg_values_supported: ["RS256"],
            }),
          );
        if (req.url === "/keys")
          return res.end(
            JSON.stringify({
              keys: [
                {
                  ...publicKey.export({ format: "jwk" }),
                  kid: "one",
                  alg: "RS256",
                  use: "sig",
                },
              ],
            }),
          );
        if (req.url !== "/token") {
          res.writeHead(404);
          return res.end();
        }
        let body = "";
        for await (const part of req) body += part;
        const verifier = new URLSearchParams(body).get("code_verifier");
        assert.equal(
          createHash("sha256").update(verifier).digest("base64url"),
          params.get("code_challenge"),
        );
        const now = Math.floor(Date.now() / 1000);
        const claims = {
          iss: issuer,
          aud: "test",
          iat: now,
          exp: now + 300,
          nonce: params.get("nonce"),
          sub: "person",
          tenant_id: "acme",
          amr: ["mfa"],
          groups: ["blue"],
          ...extra,
        };
        const token =
          encode({ alg: "RS256", kid: "one" }) + "." + encode(claims);
        res.end(
          JSON.stringify({
            access_token: "test",
            token_type: "Bearer",
            id_token:
              token +
              "." +
              sign("RSA-SHA256", Buffer.from(token), privateKey).toString(
                "base64url",
              ),
          }),
        );
      },
    );
    provider.listen(0, "127.0.0.1");
    await once(provider, "listening");
    const issuer = "https://127.0.0.1:" + provider.address().port;
    t.after(() => provider.close());
    const child = spawn(process.execPath, [".next/standalone/server.js"], {
      env: {
        ...process.env,
        PORT: String(port),
        HOSTNAME: "127.0.0.1",
        NODE_EXTRA_CA_CERTS: cert,
        CUTOS_OIDC_ISSUER: issuer,
        CUTOS_PUBLIC_ORIGIN: "https://example.test",
        CUTOS_OIDC_CLIENT_ID: "test",
        CUTOS_OIDC_CLIENT_SECRET: randomBytes(32).toString("hex"),
        CUTOS_AUTH_SECRET: randomBytes(32).toString("hex"),
        CUTOS_TENANT_ID: "acme",
        CUTOS_OIDC_GROUP_ANALYST: "blue",
      },
      stdio: ["ignore", "ignore", "inherit"],
    });
    t.after(() => child.kill());
    for (let i = 0; i < 100; i++) {
      try {
        await fetch(local + "/api/health");
        break;
      } catch {
        await delay(50);
      }
    }
    assert.equal(
      (await fetch(local + "/api/auth", { method: "POST" })).status,
      403,
    );
    const login = await fetch(local + "/login", { redirect: "manual" });
    assert.equal(login.status, 307);
    assert.equal(new URL(login.headers.get("location")).search, "?sso=start");
    assert.equal(
      (await fetch(local + "/api/auth?code=test&state=invalid")).status,
      403,
    );
    for (const claims of [
      { tenant_id: "other" },
      { groups: ["unknown"] },
      { amr: ["pwd"] },
      { nonce: "wrong" },
      {},
    ]) {
      extra = claims;
      const first = await fetch(local + "/api/auth?sso=start", {
        redirect: "manual",
      });
      assert.equal(first.status, 307);
      params = new URL(first.headers.get("location")).searchParams;
      const cookie = first.headers.get("set-cookie").split(";")[0];
      const response = await fetch(
        local + "/api/auth?code=test&state=" + params.get("state"),
        { headers: { cookie }, redirect: "manual" },
      );
      if (Object.keys(extra).length) {
        assert.equal(response.status, 403);
        continue;
      }
      assert.equal(response.status, 307);
      const session = response.headers
        .getSetCookie()
        .find((c) => c.startsWith("cutos_session="));
      const payload = JSON.parse(
        Buffer.from(session.split("=")[1].split(".")[0], "base64url"),
      );
      assert.equal(payload.role, "analyst");
      assert.equal(payload.tenant, "acme");
      assert.ok(payload.exp - payload.iat <= 300);
    }
  },
);
