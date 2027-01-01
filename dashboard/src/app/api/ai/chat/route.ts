import { requireRole } from "@/lib/auth";
import { enforceReadOnlySql, validateAnalystPrompt } from "@/lib/chat-guardrails";
import { queryClickHouse } from "@/lib/clickhouse";
import { checkRateLimit } from "@/lib/rate-limit";
import { NextRequest, NextResponse } from "next/server";

// The analyst chooses an intent. Neither prompts nor event text become SQL or instructions.
const intents = [
  { pattern: /^(summarize alerts|summarize the current critical and high severity alerts)$/i,
    sql: "SELECT severity, count() AS alerts FROM clif_logs.security_events WHERE timestamp >= now() - INTERVAL 24 HOUR AND severity >= 3 GROUP BY severity ORDER BY severity DESC LIMIT 2" },
  { pattern: /^(top threats|what are the top active threats in the last 24 hours\??)$/i,
    sql: "SELECT category, count() AS alerts FROM clif_logs.security_events WHERE timestamp >= now() - INTERVAL 24 HOUR AND severity >= 3 GROUP BY category ORDER BY alerts DESC LIMIT 10" },
  { pattern: /^(mitre mapping|map recent attacks to MITRE ATT&CK techniques)$/i,
    sql: "SELECT mitre_technique, count() AS events FROM clif_logs.security_events WHERE timestamp >= now() - INTERVAL 24 HOUR AND mitre_technique != '' GROUP BY mitre_technique ORDER BY events DESC LIMIT 20" },
];

export async function POST(req: NextRequest) {
  const access = await requireRole("analyst");
  if (access instanceof Response) return access;
  const body = await req.json().catch(() => null);
  const prompt = validateAnalystPrompt(body?.message ?? body?.prompt);
  const intent = intents.find(i => i.pattern.test(prompt.cleaned ?? ""));
  if (!intent) return NextResponse.json({
    response: "For the last 24 hours, ask for Summarize alerts, Top threats or MITRE mapping.",
    available: false,
  });
  const limited = await checkRateLimit(access.sub, { maxTokens: 6, refillRate: 0.2 }, "/api/ai/chat");
  if (limited) return limited;
  const { sanitizedSql: sql } = enforceReadOnlySql(intent.sql);
  if (!sql) return NextResponse.json({ error: "Invalid query template" }, { status: 500 });
  const start = Date.now();
  try {
    const { data } = await queryClickHouse(sql);
    const elapsedMs = Date.now() - start;
    const answer = data.length ? JSON.stringify(data) : "Unverified — no matching rows.";
    return NextResponse.json({
      model: "ClickHouse", available: true, sql, elapsedMs, rows: data.length,
      response: `Last 24 hours\n${answer}\n\n${sql}\n${data.length} rows in ${elapsedMs} ms`,
    });
  } catch {
    return NextResponse.json({ error: "Query unavailable" }, { status: 503 });
  }
}
