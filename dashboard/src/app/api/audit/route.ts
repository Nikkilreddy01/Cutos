import { NextRequest, NextResponse } from "next/server";
import { getRecentAuditEvents } from "@/lib/audit";
import { requireRole } from "@/lib/auth";

export const dynamic = "force-dynamic";

/**
 * GET /api/audit — Search recent hash-chained audit events (auditor+).
 */
export async function GET(req: NextRequest) {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;

  const limitParam = Number.parseInt(req.nextUrl.searchParams.get("limit") || "100", 10);
  const events = getRecentAuditEvents({
    actor: req.nextUrl.searchParams.get("actor") || undefined,
    action: req.nextUrl.searchParams.get("action") || undefined,
    outcome: req.nextUrl.searchParams.get("outcome") || undefined,
    q: req.nextUrl.searchParams.get("q") || undefined,
    limit: Number.isFinite(limitParam) ? limitParam : 100,
  });

  return NextResponse.json({
    count: events.length,
    source: "process_ring_buffer",
    events,
  });
}
