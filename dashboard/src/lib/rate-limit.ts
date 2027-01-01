import { NextResponse } from "next/server";
import { getStateStore, stateKey } from "./state-store";

export interface RateLimitConfig {
  maxTokens: number;
  refillRate: number;
}

export async function checkRateLimit(
  clientId: string,
  { maxTokens, refillRate }: RateLimitConfig,
  routePath: string,
): Promise<NextResponse | null> {
  try {
    const key = stateKey("rate", JSON.stringify([routePath, clientId]));
    const retry = await getStateStore().consume(key, maxTokens, refillRate);
    if (!retry) return null;
    return NextResponse.json({ error: "Too many requests. Please retry later." }, {
      status: 429,
      headers: {
        "Retry-After": String(retry),
        "X-RateLimit-Limit": String(maxTokens),
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": String(Math.ceil(Date.now() / 1000) + retry),
      },
    });
  } catch {
    return NextResponse.json({ error: "Rate limiter unavailable" }, {
      status: 503, headers: { "Retry-After": "1" },
    });
  }
}

// Only trust forwarding headers behind a proxy that overwrites client input.
export function getClientId(request: Request): string {
  if (process.env.CUTOS_TRUST_PROXY !== "true") return "direct";
  const forwarded = request.headers.get("x-forwarded-for")?.split(",")[0].trim();
  return (forwarded || request.headers.get("x-real-ip") || "unknown").slice(0, 64);
}
