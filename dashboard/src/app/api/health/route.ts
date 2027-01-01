import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const CH_HOST = process.env.CH_HOST || "clickhouse";
const CH_PORT = process.env.CH_PORT || "8123";

/**
 * GET /api/health — Liveness endpoint; add ?deep=1 to probe ClickHouse readiness.
 */
export async function GET(req: NextRequest) {
  const deep = req.nextUrl.searchParams.get("deep") === "1";
  const payload: Record<string, unknown> = {
    status: "ok",
    service: "cutos-dashboard",
    uptime_seconds: Math.round(process.uptime()),
    timestamp: new Date().toISOString(),
  };

  if (!deep) {
    return NextResponse.json(payload);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const resp = await fetch(`http://${CH_HOST}:${CH_PORT}/ping`, {
      signal: controller.signal,
      cache: "no-store",
    });
    const clickhouseOk = resp.ok;
    payload.checks = { clickhouse: clickhouseOk ? "ok" : `http_${resp.status}` };
    if (!clickhouseOk) {
      payload.status = "degraded";
      return NextResponse.json(payload, { status: 503 });
    }
    return NextResponse.json(payload);
  } catch (err) {
    payload.status = "degraded";
    payload.checks = {
      clickhouse: err instanceof Error ? err.message : "unreachable",
    };
    return NextResponse.json(payload, { status: 503 });
  } finally {
    clearTimeout(timer);
  }
}
