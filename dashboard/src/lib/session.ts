// Shared by the Edge middleware and the server-side API guard.
export const AUTH_COOKIE = "cutos_session";
export const LEGACY_COOKIE = "clif_session";
export const TOKEN_MAX_AGE = 86_400;
export type UserRole = "admin" | "analyst" | "auditor" | "read_only";

export interface SessionPayload {
  iat: number;
  exp: number;
  sub: string;
  role: UserRole;
  tenant?: string;
  issuer?: string;
}

export function isRole(role: unknown): role is UserRole {
  return role === "admin" || role === "analyst" || role === "auditor" || role === "read_only";
}

export function getSecret(): string {
  const secret = process.env.CUTOS_AUTH_SECRET || process.env.CLIF_AUTH_SECRET;
  if (process.env.NODE_ENV === "production" && (!secret || secret.length < 32)) {
    throw new Error("CUTOS_AUTH_SECRET (min 32 chars) must be set in production");
  }
  return secret || "dev-only-cutos-session-secret-change-in-production";
}

function decode(value: string) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
}

export async function parseSessionToken(token?: string): Promise<SessionPayload | null> {
  if (!token || token.length > 4096) return null;
  const [body, signature, ...extra] = token.split(".");
  if (!body || !signature || extra.length) return null;
  try {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey("raw", encoder.encode(getSecret()),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("HMAC", key, decode(signature), encoder.encode(body))) return null;
    const data = JSON.parse(new TextDecoder().decode(decode(body)));
    const now = Math.floor(Date.now() / 1000);
    if ((data.issuer || process.env.CUTOS_OIDC_REQUIRED === "true") &&
        (!data.issuer || data.issuer !== process.env.CUTOS_OIDC_ISSUER)) return null;
    if ((data.tenant ?? "default") !== (process.env.CUTOS_TENANT_ID || "default")) return null;
    if (!Number.isSafeInteger(data.exp) || data.exp <= now ||
        !Number.isSafeInteger(data.iat) || data.iat > now + 60 ||
        data.exp - data.iat > TOKEN_MAX_AGE || data.exp <= data.iat ||
        typeof data.sub !== "string" || !data.sub.trim() || !isRole(data.role)) return null;
    return data;
  } catch {
    return null;
  }
}
