import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createServer } from "node:https";
import { createServer as reserve } from "node:net";
import { execFileSync, spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";

async function listen(server) {
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  return server.address().port;
}
const encode = obj => Buffer.from(JSON.stringify(obj)).toString("base64url");

test("OIDC code flow with TLS, PKCE, tenant, MFA and group checks", async t => {
  const dir = mkdtempSync(tmpdir() + "/cutos-provider-");
  t.after(() => rmSync(dir, { recursive: true }));
  const crt = dir + "/cert.pem", key = dir + "/key.pem";
  execFileSync("openssl", ["req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", key,
    "-out", crt, "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-days", "1"],
    { stdio: "ignore" });
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  let flow, claims;
  const provider = createServer({ cert: readFileSync(crt), key: readFileSync(key) }, async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    if (req.url === "/.well-known/openid-configuration") return res.end(JSON.stringify({
      issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
      jwks_uri: issuer + "/keys", response_types_supported: ["code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"], token_endpoint_auth_methods_supported: ["client_secret_basic"]
    }));
    if (req.url === "/keys") return res.end(JSON.stringify({
      keys: [{ ...publicKey.export({ format: "jwk" }), kid: "test", alg: "RS256", use: "sig" }]
    }));
    assert.equal(req.url, "/token");
    let body = "";
    for await (const chunk of req) body += chunk;
    const verifier = new URLSearchParams(body).get("code_verifier");
    assert.equal(createHash("sha256").update(verifier).digest("base64url"), flow.get("code_challenge"));
    const iat = Math.floor(Date.now() / 1000);
    const input = encode({ alg: "RS256", kid: "test" }) + "." + encode({
      iss: issuer, sub: "person", aud: "dashboard", iat, exp: iat + 180, nonce: flow.get("nonce"),
      tid: "alpha", groups: ["reports"], amr: ["mfa"], ...claims
    });
    const id_token = input + "." + sign("sha256", Buffer.from(input), privateKey).toString("base64url");
    res.end(JSON.stringify({ id_token, access_token: "unused", token_type: "Bearer" }));
  });
  const issuer = "https://127.0.0.1:" + await listen(provider);
  t.after(() => provider.close());
  const socket = reserve(), port = await listen(socket);
  socket.close();
  const child = spawn(process.execPath, [".next/standalone/server.js"], {
    env: { ...process.env, NODE_EXTRA_CA_CERTS: crt, HOSTNAME: "127.0.0.1", PORT: String(port),
      CUTOS_OIDC_ISSUER: issuer, CUTOS_TENANT_ID: "alpha", CUTOS_PUBLIC_ORIGIN: "https://example.test",
      CUTOS_AUTH_SECRET: randomBytes(32).toString("hex"), CUTOS_OIDC_REQUIRED: "true",
      CUTOS_OIDC_CLIENT_ID: "dashboard", CUTOS_OIDC_CLIENT_SECRET: randomBytes(32).toString("hex"),
      CUTOS_OIDC_GROUP_ROLES: JSON.stringify({ reports: "read_only", ops: "admin" }) },
    stdio: ["ignore", "ignore", "inherit"]
  });
  t.after(() => child.kill());
  const url = "http://127.0.0.1:" + port + "/api/auth";
  for (let i = 0; i < 200; i++) {
    if (await fetch(url).then(r => r.ok, () => false)) break;
    await delay(50);
  }
  assert.equal((await fetch(url, { method: "POST" })).status, 403);
  for (const overrides of [{}, { tid: "beta" }, { amr: [] }, { groups: ["reports", "ops"] },
                           { groups: [] }, { nonce: "wrong" }]) {
    claims = overrides;
    const start = await fetch(url + "?start=1", { redirect: "manual" });
    assert.equal(start.status, 303);
    flow = new URL(start.headers.get("location")).searchParams;
    const cookie = start.headers.get("set-cookie").split(";")[0];
    const callback = await fetch(url + "?code=test&state=" + flow.get("state"),
      { redirect: "manual", headers: { cookie } });
    if (Object.keys(overrides).length) {
      assert.equal(callback.status, 403);
      assert.equal(callback.headers.get("set-cookie"), null);
    } else {
      assert.equal(callback.status, 303);
      const token = callback.headers.get("set-cookie").match(/cutos_session=([^.]+)/)[1];
      const session = JSON.parse(Buffer.from(token, "base64url"));
      assert.equal(session.role, "read_only");
      assert.equal(session.issuer, issuer);
      assert.ok(session.exp - session.iat <= 180);
    }
  }
});
