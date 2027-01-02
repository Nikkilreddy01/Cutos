import { requireRole } from "@/lib/auth";
import { NextRequest, NextResponse } from "next/server";
import {
  enforceReadOnlySql,
  formatCitations,
  validateAnalystPrompt,
} from "@/lib/chat-guardrails";
import { queryClickHouse } from "@/lib/clickhouse";
import { checkRateLimit } from "@/lib/rate-limit";

// Each intent maps to a fixed query. Neither analyst nor log text is executable.
const plans = [
  {
    pattern: /\b(verdicts?|verified|verifier)\b/i,
    table: "verifier_results",
    time: "completed_at",
    fields: "toString(verification_id) AS id, trace_id, verdict, confidence",
  },
  {
    pattern: /\b(escalations?|triage|scores?)\b/i,
    table: "triage_scores",
    time: "timestamp",
    fields: "toString(event_id) AS id, trace_id, adjusted_score, action",
    where: " AND action = 'escalate'",
  },
  {
    pattern: /\b(alerts?|security events?|threats?)\b/i,
    table: "security_events",
    time: "timestamp",
    fields: "toString(event_id) AS id, trace_id, severity, category",
  },
];

export async function POST(req: NextRequest) {
  const access = await requireRole("analyst");
  if (access instanceof Response) return access;
  const limited = await checkRateLimit(
    access.sub,
    { maxTokens: 10, refillRate: 1 },
    "/api/ai/chat",
  );
  if (limited) return limited;
  const body = await req.json().catch(() => null);
  const prompt = validateAnalystPrompt(body?.message ?? body?.prompt);
  const plan = plans.find((p) => p.pattern.test(prompt.cleaned ?? ""));
  if (!plan)
    return NextResponse.json({
      response:
        "Ask about recent verdicts, triage escalations or security alerts. Each query covers the last hour.",
      model: "Cutos query catalog",
    });
  const query = enforceReadOnlySql(
    `SELECT ${plan.fields}, ${plan.time} FROM clif_logs.${plan.table} WHERE ${plan.time} >= now() - INTERVAL 1 HOUR${plan.where ?? ""} ORDER BY ${plan.time} DESC LIMIT 10`,
    10,
  );
  if (!query.allowed || !query.sanitizedSql)
    return NextResponse.json({ error: "Invalid plan" }, { status: 400 });
  const sql = query.sanitizedSql;
  const start = performance.now();
  try {
    const { data } = await queryClickHouse(sql);
    const elapsedMs = Math.round(performance.now() - start);
    const sources = formatCitations([
      { table: plan.table, window: "last hour", rowCount: data.length },
    ]);
    const rows = data.length
      ? data.map((row) => JSON.stringify(row)).join("\n")
      : "Unverified. No matching rows.";
    return NextResponse.json({
      model: "Cutos query catalog",
      sources,
      sql,
      elapsedMs,
      rowCount: data.length,
      data,
      response: `${sources[0]} · ${elapsedMs} ms\n${sql}\n${rows}`,
    });
  } catch {
    return NextResponse.json(
      { error: "Evidence query unavailable", sql },
      { status: 503 },
    );
  }
}
