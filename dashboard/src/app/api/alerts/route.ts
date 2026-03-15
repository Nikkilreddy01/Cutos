import { NextResponse } from "next/server";
import { queryClickHouse } from "@/lib/clickhouse";
import { cached } from "@/lib/cache";
import { checkRateLimit, getClientId } from "@/lib/rate-limit";
import { log } from "@/lib/logger";

export const dynamic = "force-dynamic";

/** Explicit columns — never SELECT * in production */
const ALERT_COLUMNS = [
  "toString(se.event_id) AS event_id",
  "se.timestamp",
  "se.severity",
  "se.category",
  "se.source AS log_source",
  "se.description",
  "se.hostname",
  "se.user_id",
  "se.mitre_tactic",
  "se.mitre_technique",
  "coalesce(ts.adjusted_score, 0) AS confidence",
].join(", ");

interface CHAlertRow {
  event_id: string;
  timestamp: string;
  severity: number;
  category: string;
  log_source: string;
  description: string;
  hostname: string;
  user_id: string;
  mitre_tactic: string;
  mitre_technique: string;
  confidence: number;
}

export async function GET(request: Request) {
  const rateLimited = checkRateLimit(getClientId(request), { maxTokens: 30, refillRate: 2 }, "/api/alerts");
  if (rateLimited) return rateLimited;

  try {
    const data = await cached("alerts:recent", 8_000, async () => {
      const [result, alertsResult] = await Promise.allSettled([
        queryClickHouse<{ severity: number; cnt: string }>(
          `SELECT severity, count() AS cnt
           FROM clif_logs.security_events
           WHERE severity >= 2
             AND timestamp >= now() - INTERVAL 30 DAY
           GROUP BY severity
           ORDER BY severity DESC`
        ),
        queryClickHouse<CHAlertRow>(
          `SELECT ${ALERT_COLUMNS}
           FROM clif_logs.security_events AS se
           LEFT JOIN (
             SELECT event_id, argMax(adjusted_score, timestamp) AS adjusted_score
             FROM clif_logs.triage_scores
             WHERE timestamp >= now() - INTERVAL 30 DAY
             GROUP BY event_id
           ) AS ts ON ts.event_id = se.event_id
           WHERE se.severity >= 2
             AND se.timestamp >= now() - INTERVAL 30 DAY
           ORDER BY se.timestamp DESC
           LIMIT 100`
        ),
      ]);

      /* Build summary counts keyed by severity level */
      const summaryRows =
        result.status === "fulfilled" ? result.value.data : [];
      let critical = 0, high = 0, medium = 0, low = 0, total = 0;
      for (const r of summaryRows) {
        const cnt = Number(r.cnt);
        total += cnt;
        if (r.severity >= 4) critical += cnt;
        else if (r.severity === 3) high += cnt;
        else if (r.severity === 2) medium += cnt;
        else if (r.severity === 1) low += cnt;
      }

      /* Transform ClickHouse rows to frontend Alert shape */
      const rawAlerts =
        alertsResult.status === "fulfilled" ? alertsResult.value.data : [];
      const alerts = rawAlerts.map((row) => ({
        id: row.event_id,
        title: row.description || `${row.category} event on ${row.hostname}`,
        severity: row.severity,
        status: "open",
        source: row.log_source || row.category || "unknown",
        timestamp: row.timestamp,
        count: 1,
        mitre: row.mitre_technique || row.mitre_tactic || undefined,
        assignee: row.user_id || undefined,
        ai_classified: true,
        confidence: Number(row.confidence) || 0,
        hostname: row.hostname,
        category: row.category,
      }));

      return { alerts, total, critical, high, medium, low };
    });

    return NextResponse.json(data);
  } catch (err) {
    log.error("Alerts API failed", {
      component: "api/alerts",
      error: err instanceof Error ? err.message : "unknown",
    });
    return NextResponse.json(
      { error: "Failed to fetch alerts" },
      { status: 500 }
    );
  }
}
