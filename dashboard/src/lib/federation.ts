import { createHmac, timingSafeEqual } from "node:crypto";
import { generators, Issuer } from "openid-client";
import { NextRequest, NextResponse } from "next/server";
import { AUTH_COOKIE, createSessionToken } from "./auth";
import { getSecret, isRole, type UserRole } from "./session";
import { emitAuditEvent } from "./audit";

const FLOW = "__Host-cutos-oidc";
const cookie = { httpOnly: true, secure: true, sameSite: "lax" as const, path: "/" };
const mac = (value: string) => createHmac("sha256", getSecret()).update("oidc-flow:" + value).digest();
const denied = () => NextResponse.json({ error: "Identity verification failed" }, { status: 403 });

function endpoint(value: unknown) {
  if (typeof value !== "string") throw new Error("Missing endpoint");
  const url = new URL(value || "");
  if (url.protocol !== "https:" || url.username || url.password || url.hash) throw new Error("Unsafe endpoint");
  return url;
}

export async function federation(req: NextRequest) {
  const issuer = process.env.CUTOS_OIDC_ISSUER;
  if (!issuer) return NextResponse.json({ enabled: false }, { status: 404 });
  try {
    const origin = endpoint(process.env.CUTOS_PUBLIC_ORIGIN).origin;
    const redirect = origin + "/api/auth";
    const tenant = process.env.CUTOS_TENANT_ID;
    const clientId = process.env.CUTOS_OIDC_CLIENT_ID;
    const secret = process.env.CUTOS_OIDC_CLIENT_SECRET;
    if (!tenant || !clientId || !secret) return denied();
    endpoint(issuer);
    const provider = await Issuer.discover(issuer);
    if (provider.issuer !== issuer) return denied();
    for (const url of [provider.authorization_endpoint, provider.token_endpoint, provider.jwks_uri]) endpoint(url);
    const client = new provider.Client({ client_id: clientId, client_secret: secret,
      redirect_uris: [redirect], response_types: ["code"], id_token_signed_response_alg: "RS256" });
    if (req.nextUrl.search === "?start=1") {
      const state = generators.state(), nonce = generators.nonce(), verifier = generators.codeVerifier();
      const flow = Buffer.from(JSON.stringify({ state, nonce, verifier, tenant, issuer, clientId,
        expires: Date.now() + 300000 })).toString("base64url");
      const response = NextResponse.redirect(client.authorizationUrl({ scope: "openid profile",
        redirect_uri: redirect, state, nonce, code_challenge: generators.codeChallenge(verifier),
        code_challenge_method: "S256", response_type: "code" }), 303);
      response.cookies.set(FLOW, flow + "." + mac(flow).toString("base64url"), { ...cookie, maxAge: 300 });
      return response;
    }
    const [body, sig, ...extra] = (req.cookies.get(FLOW)?.value || "").split(".");
    if (!body || !sig || extra.length || !timingSafeEqual(mac(body), Buffer.from(sig, "base64url"))) return denied();
    const flow = JSON.parse(Buffer.from(body, "base64url").toString());
    if (flow.expires < Date.now() || flow.tenant !== tenant || flow.issuer !== issuer || flow.clientId !== clientId)
      return denied();
    const tokens = await client.callback(redirect, client.callbackParams(req.url),
      { state: flow.state, nonce: flow.nonce, code_verifier: flow.verifier, response_type: "code" });
    const claims = tokens.claims();
    const claim = process.env.CUTOS_OIDC_TENANT_CLAIM || "tid";
    if (claims[claim] !== (process.env.CUTOS_OIDC_TENANT || tenant) || !claims.sub ||
        !Array.isArray(claims.amr) || !claims.amr.includes("mfa") || !Array.isArray(claims.groups))
      return denied();
    const mapping = JSON.parse(process.env.CUTOS_OIDC_GROUP_ROLES || "{}");
    const roles = new Set<UserRole>();
    for (const group of claims.groups) {
      if (typeof group === "string" && Object.prototype.hasOwnProperty.call(mapping, group) && isRole(mapping[group]))
        roles.add(mapping[group]);
    }
    if (roles.size !== 1) return denied();
    const [role] = Array.from(roles);
    const sub = "oidc:" + encodeURIComponent(issuer) + ":" + encodeURIComponent(claims.sub);
    const ttl = Math.min(3600, claims.exp - Math.floor(Date.now() / 1000));
    if (ttl <= 0 || sub.length > 512) return denied();
    const response = NextResponse.redirect(origin + "/dashboard", 303);
    response.cookies.set(FLOW, "", { ...cookie, maxAge: 0 });
    response.cookies.set(AUTH_COOKIE, createSessionToken(sub, role, ttl, issuer), { ...cookie, maxAge: ttl });
    response.headers.set("Referrer-Policy", "no-referrer");
    emitAuditEvent({ actor: sub, role, action: "auth.oidc", target: tenant, outcome: "allowed" });
    return response;
  } catch {
    return denied();
  }
}
