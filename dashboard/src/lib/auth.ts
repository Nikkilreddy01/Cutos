import { cookies } from "next/headers";
import crypto from "crypto";

const AUTH_COOKIE = "clif_session";
const TOKEN_MAX_AGE = 60 * 60 * 24; // 24 hours in seconds

export type UserRole = "admin" | "analyst" | "auditor";

const ROLE_RANK: Record<UserRole, number> = {
  auditor: 1,
  analyst: 2,
  admin: 3,
};

export interface SessionPayload {
  iat: number;
  exp: number;
  sub: string;
  role: UserRole;
}

function isProduction(): boolean {
  return process.env.NODE_ENV === "production";
}

function getCredentials() {
  const username = process.env.CLIF_AUTH_USER;
  const password = process.env.CLIF_AUTH_PASS;
  if (isProduction() && (!username || !password)) {
    throw new Error("CLIF_AUTH_USER and CLIF_AUTH_PASS must be set in production");
  }
  return {
    username: username || "admin",
    password: password || "clif2026",
  };
}

function getSecret(): string {
  const secret = process.env.CLIF_AUTH_SECRET;
  if (isProduction() && (!secret || secret.length < 32)) {
    throw new Error("CLIF_AUTH_SECRET (min 32 chars) must be set in production");
  }
  return secret || "dev-only-cutos-session-secret-change-in-production";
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

/** Create a signed session token with optional subject and RBAC role. */
export function createSessionToken(
  subject: string = "admin",
  role: UserRole = "admin",
): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    iat: now,
    exp: now + TOKEN_MAX_AGE,
    sub: subject,
    role,
  };
  const b64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getSecret())
    .update(b64)
    .digest("base64url");
  return `${b64}.${sig}`;
}

/** Verify and decode a session token using constant-time HMAC comparison. */
export function parseSessionToken(token: string): SessionPayload | null {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [b64, sig] = parts;
  if (!b64 || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", getSecret())
    .update(b64)
    .digest("base64url");
  if (!timingSafeEqualString(sig, expectedSig)) return null;

  try {
    const raw = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
    if (typeof raw?.exp !== "number" || raw.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    const role: UserRole =
      raw.role === "admin" || raw.role === "analyst" || raw.role === "auditor"
        ? raw.role
        : "admin";
    return {
      iat: typeof raw.iat === "number" ? raw.iat : 0,
      exp: raw.exp,
      sub: typeof raw.sub === "string" ? raw.sub : "admin",
      role,
    };
  } catch {
    return null;
  }
}

/** Verify a session token is valid and not expired. */
export function verifySessionToken(token: string): boolean {
  return parseSessionToken(token) !== null;
}

/** Return true when session role satisfies required minimum RBAC role. */
export function hasRole(session: SessionPayload | null, required: UserRole): boolean {
  if (!session) return false;
  return ROLE_RANK[session.role] >= ROLE_RANK[required];
}

/** Validate login credentials in constant time. */
export function validateCredentials(
  username: string,
  password: string,
): boolean {
  const creds = getCredentials();
  const userMatch = timingSafeEqualString(username, creds.username);
  const passMatch = timingSafeEqualString(password, creds.password);
  return userMatch && passMatch;
}

/** Retrieve the verified session payload for server components/routes. */
export async function getSession(): Promise<SessionPayload | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(AUTH_COOKIE)?.value;
  if (!token) return null;
  return parseSessionToken(token);
}

/** Check if current request is authenticated (server component). */
export async function isAuthenticated(): Promise<boolean> {
  return (await getSession()) !== null;
}

export { AUTH_COOKIE, TOKEN_MAX_AGE };
