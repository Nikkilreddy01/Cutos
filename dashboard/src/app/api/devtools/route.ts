import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { queryClickHouse } from "@/lib/clickhouse";

export const dynamic = "force-dynamic";

const FORBIDDEN_SQL = /(;|--|\/\*|\*\/|\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|RENAME|OPTIMIZE|SYSTEM|ATTACH|DETACH|GRANT|REVOKE|SET|USE)\b)/i;
const MAX_LIMIT = 200;

function validateReadOnlySql(sql: string): { ok: boolean; error?: string; safeSql?: string } {
  const trimmed = sql.trim();
  if (!trimmed || trimmed.length > 4000) {
    return { ok: false, error: "Supply a SELECT query between 1 and 4000 characters" };
  }
  if (!/^SELECT\s+/i.test(trimmed)) {
    return { ok: false, error: "Only read-only SELECT statements are allowed" };
  }
  if (FORBIDDEN_SQL.test(trimmed)) {
    return { ok: false, error: "Query contains forbidden keywords, comments, or statement separators" };
  }
  if (!/\bFROM\s+clif_logs\.(raw_logs|security_events|process_events|network_events|triage_scores|hunter_investigations|verifier_results)\b/i.test(trimmed)) {
    return { ok: false, error: "Query must target an allowlisted clif_logs.* table" };
  }
  const hasLimit = /\bLIMIT\s+\d+/i.test(trimmed);
  return { ok: true, safeSql: hasLimit ? trimmed : `${trimmed} LIMIT ${MAX_LIMIT}` };
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const sql = typeof body?.sql === "string" ? body.sql : "";
  const check = validateReadOnlySql(sql);
  if (!check.ok || !check.safeSql) {
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "devtools.sql",
      target: "clickhouse",
      outcome: "denied",
      metadata: { reason: check.error || "invalid" },
    });
    return NextResponse.json({ error: check.error || "Invalid query" }, { status: 400 });
  }
  try {
    const result = await queryClickHouse<Record<string, unknown>>(
      `${check.safeSql} SETTINGS max_execution_time=5, max_result_rows=${MAX_LIMIT}, readonly=1`,
    );
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "devtools.sql",
      target: "clickhouse",
      outcome: "executed",
      metadata: { rows: result.data.length },
    });
    return NextResponse.json({ available: true, rows: result.data.slice(0, MAX_LIMIT), sql: check.safeSql });
  } catch (err) {
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "devtools.sql",
      target: "clickhouse",
      outcome: "failed",
      metadata: { reason: err instanceof Error ? err.message.slice(0, 120) : "offline" },
    });
    return NextResponse.json(
      { available: false, validated_sql: check.safeSql, error: "ClickHouse unavailable — query passed static read-only checks." },
      { status: 503 },
    );
  }
}
