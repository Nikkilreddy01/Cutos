import { federation } from "@/lib/federation";
import { checkRateLimit, getClientId } from "@/lib/rate-limit";
import { NextRequest, NextResponse } from "next/server";
import {
  authenticate,
  LEGACY_COOKIE,
  createSessionToken,
  AUTH_COOKIE,
  TOKEN_MAX_AGE,
} from "@/lib/auth";

export async function GET(req: NextRequest) {
  if (!req.nextUrl.search) return NextResponse.json({ enabled: !!process.env.CUTOS_OIDC_ISSUER, required: process.env.CUTOS_OIDC_REQUIRED === "true" });
  const limited = await checkRateLimit(getClientId(req), { maxTokens: 12, refillRate: 0.2 }, "/api/auth/oidc");
  return limited || federation(req);
}

export async function POST(req: NextRequest) {
  if (process.env.CUTOS_OIDC_REQUIRED === "true") return NextResponse.json({ error: "SSO required" }, { status: 403 });
  const limited = await checkRateLimit(getClientId(req), { maxTokens: 10, refillRate: 0.2 }, "/api/auth");
  if (limited) return limited;
  try {
    const body = await req.json();
    const { username, password } = body;

    if (
      !username ||
      !password ||
      typeof username !== "string" ||
      typeof password !== "string"
    ) {
      return NextResponse.json(
        { error: "Username and password are required" },
        { status: 400 },
      );
    }

    // Rate-limit basic protection: reject very long inputs
    if (username.length > 128 || password.length > 128) {
      return NextResponse.json(
        { error: "Invalid credentials" },
        { status: 401 },
      );
    }

    const role = authenticate(username, password);
    if (!role) {
      return NextResponse.json(
        { error: "Invalid credentials" },
        { status: 401 },
      );
    }

    const token = createSessionToken(username, role);
    const res = NextResponse.json({ ok: true });
    res.cookies.set(AUTH_COOKIE, token, {
      httpOnly: true,
      secure: (process.env.CUTOS_HTTPS ?? process.env.CLIF_HTTPS) === "true",
      sameSite: "lax",
      path: "/",
      maxAge: TOKEN_MAX_AGE,
    });
    return res;
  } catch (err) {
    console.error("Auth API error:", err);
    return NextResponse.json({ error: "Bad request" }, { status: 400 });
  }
}

export async function DELETE() {
  const res = NextResponse.json({ ok: true });
  res.cookies.delete(LEGACY_COOKIE);
  res.cookies.set(AUTH_COOKIE, "", {
    httpOnly: true,
    secure: (process.env.CUTOS_HTTPS ?? process.env.CLIF_HTTPS) === "true",
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
  return res;
}
