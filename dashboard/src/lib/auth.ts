import { cookies } from "next/headers";
import crypto from "crypto";
import { NextResponse } from "next/server";
import { AUTH_COOKIE, LEGACY_COOKIE, TOKEN_MAX_AGE, getSecret, isRole, parseSessionToken,
  type SessionPayload, type UserRole } from "./session";
export { AUTH_COOKIE, LEGACY_COOKIE, TOKEN_MAX_AGE, type SessionPayload, type UserRole };

const ROLE_RANK: Record<UserRole, number> = { read_only: 0, auditor: 1, analyst: 2, admin: 3 };

function isProduction(): boolean {
  return process.env.NODE_ENV === "production";
}

function getCredentials() {
  const username = process.env.CUTOS_AUTH_USER || process.env.CLIF_AUTH_USER;
  const password = process.env.CUTOS_AUTH_PASS || process.env.CLIF_AUTH_PASS;
  if (isProduction() && (!username || !password)) {
    throw new Error("CUTOS_AUTH_USER and CUTOS_AUTH_PASS must be set in production");
  }
  return {
    username: username || "admin",
    password: password || "clif2026",
  };
}

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  const maxLen = Math.max(bufA.length, bufB.length, 1);
  const paddedA = Buffer.alloc(maxLen);
  const paddedB = Buffer.alloc(maxLen);
  bufA.copy(paddedA);
  bufB.copy(paddedB);
  return crypto.timingSafeEqual(paddedA, paddedB) && bufA.length === bufB.length;
}

/** Create a signed session token with subject and RBAC role. */
export function createSessionToken(
  subject: string,
  role: UserRole,
  lifetime = TOKEN_MAX_AGE,
  issuer?: string,
): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    iat: now,
    exp: now + Math.min(lifetime, TOKEN_MAX_AGE),
    sub: subject,
    tenant: process.env.CUTOS_TENANT_ID || "default",
    issuer,
    role,
  };
  const b64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSecret())
    .update(b64)
    .digest("base64url");
  return `${b64}.${sig}`;
}

/** Return true when session role satisfies required minimum RBAC role. */
export function hasRole(session: SessionPayload | null, required: UserRole): boolean {
  if (!session) return false;
  return ROLE_RANK[session.role] >= ROLE_RANK[required];
}

/** Validate login credentials in constant time. */
export function authenticate(
  username: string,
  password: string,
): UserRole | null {
  const role = process.env.CUTOS_AUTH_ROLE || "admin";
  if (!isRole(role)) throw new Error("Invalid CUTOS_AUTH_ROLE");
  const creds = getCredentials();
  const userMatch = timingSafeEqualString(username, creds.username);
  const passMatch = timingSafeEqualString(password, creds.password);
  return userMatch && passMatch ? role : null;
}

/** Retrieve the verified session payload for server components/routes. */
export async function getSession(): Promise<SessionPayload | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(AUTH_COOKIE)?.value ?? cookieStore.get(LEGACY_COOKIE)?.value;
  if (!token) return null;
  return parseSessionToken(token);
}

/** Check if current request is authenticated (server component). */
export async function isAuthenticated(): Promise<boolean> {
  return (await getSession()) !== null;
}

export async function requireRole(required: UserRole) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  if (!hasRole(session, required)) {
    return NextResponse.json({ error: "Insufficient role" }, { status: 403 });
  }
  return session;
}
