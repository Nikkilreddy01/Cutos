import { NextRequest, NextResponse } from "next/server";
import { AUTH_COOKIE, LEGACY_COOKIE, parseSessionToken } from "./lib/session";

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  if (pathname === "/login" && process.env.CUTOS_OIDC_ISSUER) {
    return NextResponse.redirect(new URL("/api/auth?sso=start", request.url));
  }
  // Each API handler verifies its own role and returns JSON on denial.
  if (pathname === "/login" || pathname.startsWith("/api/")) return NextResponse.next();
  const token = request.cookies.get(AUTH_COOKIE)?.value ?? request.cookies.get(LEGACY_COOKIE)?.value;
  if (!await parseSessionToken(token)) return NextResponse.redirect(new URL("/login", request.url));
  return NextResponse.next();
}

export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };
