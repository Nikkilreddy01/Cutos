import { createHmac } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import * as oidc from "openid-client";
import { AUTH_COOKIE, createSessionToken, TOKEN_MAX_AGE } from "./auth";
import { getSecret, type UserRole } from "./session";
import { checkRateLimit, getClientId } from "./rate-limit";

const cookie = "__Host-cutos-login";
const options = {
  secure: true,
  httpOnly: true,
  sameSite: "lax" as const,
  path: "/",
};

function mappedRole(
  claims: Record<string, unknown>,
  tenant: string,
): UserRole | undefined {
  if (claims.tenant_id !== tenant || !Array.isArray(claims.groups)) return;
  if (!Array.isArray(claims.amr) || !claims.amr.includes("mfa")) return;
  for (const role of ["admin", "analyst", "auditor"] as const) {
    const group = process.env[`CUTOS_OIDC_GROUP_${role.toUpperCase()}`];
    if (group && claims.groups.includes(group)) return role;
  }
}

// Bind the authorization response to a short-lived host-only browser cookie.
function binding(seed: string, label: string) {
  return createHmac("sha256", getSecret())
    .update(`oidc/${label}/${seed}`)
    .digest("base64url");
}

export async function oidcLogin(req: NextRequest) {
  const issuer = process.env.CUTOS_OIDC_ISSUER;
  if (!issuer) return new NextResponse(null, { status: 404 });
  const limited = await checkRateLimit(
    getClientId(req),
    { maxTokens: 30, refillRate: 1 },
    "/api/auth/oidc",
  );
  if (limited) return limited;
  try {
    const id = process.env.CUTOS_OIDC_CLIENT_ID;
    const secret = process.env.CUTOS_OIDC_CLIENT_SECRET;
    const tenant = process.env.CUTOS_TENANT_ID;
    const callback = new URL("/api/auth", process.env.CUTOS_PUBLIC_ORIGIN);
    if (
      !id ||
      !secret ||
      !tenant ||
      !issuer.startsWith("https:") ||
      callback.protocol !== "https:"
    ) {
      throw new Error();
    }
    const start = req.nextUrl.search === "?sso=start";
    const seed = start ? oidc.randomState() : req.cookies.get(cookie)?.value;
    if (!seed || seed.length > 128) throw new Error();
    const state = binding(seed, "state");
    const nonce = binding(seed, "nonce");
    const verifier = binding(seed, "pkce");
    if (!start && req.nextUrl.searchParams.get("state") !== state)
      throw new Error();
    const config = await oidc.discovery(
      new URL(issuer),
      id,
      secret,
      oidc.ClientSecretBasic(secret),
      { timeout: 5 },
    );
    oidc.enableNonRepudiationChecks(config);
    if (start) {
      const dest = oidc.buildAuthorizationUrl(config, {
        redirect_uri: callback.href,
        scope: process.env.CUTOS_OIDC_SCOPE || "openid profile",
        state,
        nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
      });
      const response = NextResponse.redirect(dest);
      response.cookies.set(cookie, seed, { ...options, maxAge: 300 });
      response.headers.set("Cache-Control", "no-store");
      return response;
    }
    callback.search = req.nextUrl.search;
    const tokens = await oidc.authorizationCodeGrant(config, callback, {
      expectedState: state,
      expectedNonce: nonce,
      pkceCodeVerifier: verifier,
    });
    const claims = tokens.claims();
    const role = claims && mappedRole(claims, tenant);
    if (!claims?.sub || !role) throw new Error();
    const lifetime = Math.min(
      TOKEN_MAX_AGE,
      claims.exp - Math.floor(Date.now() / 1000),
    );
    if (lifetime <= 0) throw new Error();
    const response = NextResponse.redirect(new URL("/dashboard", callback));
    response.cookies.set(cookie, "", { ...options, maxAge: 0 });
    response.cookies.set(
      AUTH_COOKIE,
      createSessionToken(claims.sub, role, lifetime),
      { ...options, maxAge: lifetime },
    );
    response.headers.set("Cache-Control", "no-store");
    response.headers.set("Referrer-Policy", "no-referrer");
    return response;
  } catch {
    return NextResponse.json(
      { error: "Single sign-on failed" },
      { status: 403 },
    );
  }
}
