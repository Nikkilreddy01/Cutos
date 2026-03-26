import { NextResponse } from "next/server";
import { queryClickHouse } from "@/lib/clickhouse";
import { cached } from "@/lib/cache";

const AI_SERVICE_URL = process.env.AI_SERVICE_URL || "http://localhost:8200";

/** Agent role descriptions */
const AGENT_ROLES: Record<string, string> = {
  triage: "Risk scoring & classification",
  hunter: "Threat hunting & correlation",
  verifier: "Verdict verification",
  xai: "Explainability (SHAP)",
};

/**
 * Probe all agents via the XAI service's /cluster/health endpoint.
 * This works even when the GCP firewall blocks direct access to agent ports,
 * because the XAI service checks them internally on the Docker network.
 */
async function probeAgentsViaCluster(): Promise<
  Array<{ name: string; role: string; status: string; cases_handled: number; avg_response_time: number; error_count: number }>
> {
  try {
    const res = await fetch(`${AI_SERVICE_URL}/cluster/health`, {
      cache: "no-store",
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    return (data.agents || []).map((a: { name: string; status: string; health?: Record<string, unknown> }) => ({
      name: a.name,
      role: AGENT_ROLES[a.name] || "Unknown",
      status: a.status,
      cases_handled: Number(a.health?.batches_processed ?? a.health?.events_processed ?? 0),
      avg_response_time: Number(a.health?.avg_batch_time_ms ?? 0),
      error_count: 0,
    }));
  } catch {
    // Fallback: return all agents as unreachable
    return Object.entries(AGENT_ROLES).map(([name, role]) => ({
      name,
      role,
      status: "unreachable",
      cases_handled: 0,
      avg_response_time: 0,
      error_count: 0,
    }));
  }
}

/**
 * GET /api/ai/agents — Get status of all AI agents + recent investigations
 */
export async function GET() {
  try {
    const data = await cached("ai:agents", 10_000, async () => {
      const agents = await probeAgentsViaCluster();

      // Recent investigations from ClickHouse
      let investigations: unknown[] = [];
      try {
        const invRes = await queryClickHouse<{
          investigation_id: string; finding_type: string; severity: string;
          status: string; confidence: string; started_at: string;
        }>(
          `SELECT toString(investigation_id) AS investigation_id, finding_type, severity,
                  status, toString(confidence) AS confidence, started_at
           FROM clif_logs.hunter_investigations
           ORDER BY started_at DESC LIMIT 20`
        );
        investigations = invRes.data.map((r) => ({
          id: r.investigation_id,
          event_type: r.finding_type,
          verdict: r.status,
          confidence: Number(r.confidence),
          severity: r.severity,
          timestamp: r.started_at,
          duration: 0,
        }));
      } catch { /* no investigations table or empty */ }

      // Pipeline stats from ClickHouse
      let pipeline = { totalProcessed: 0, avgLatencyMs: 0, hmacEnabled: true };
      try {
        const countRes = await queryClickHouse<{ cnt: string }>(
          `SELECT toString(count()) AS cnt FROM clif_logs.triage_scores`
        );
        pipeline.totalProcessed = Number(countRes.data[0]?.cnt ?? 0);
        const triageAgent = agents.find((a) => a.name === "triage");
        pipeline.avgLatencyMs = triageAgent?.avg_response_time ?? 0;
      } catch { /* fallback to zeros */ }

      // Performance trends — hourly counts for each agent (last 24h)
      let performanceTrends: Array<{ hour: string; triage: number; hunter: number; verifier: number }> = [];
      try {
        const trendRes = await queryClickHouse<{ hour: string; triage: string; hunter: string; verifier: string }>(
          `SELECT
             formatDateTime(h, '%H:%M') AS hour,
             toString(t.cnt) AS triage,
             toString(hu.cnt) AS hunter,
             toString(v.cnt) AS verifier
           FROM (
             SELECT arrayJoin(
               arrayMap(x -> toStartOfHour(now()) - INTERVAL x HOUR, range(24))
             ) AS h
           ) hours
           LEFT JOIN (
             SELECT toStartOfHour(timestamp) AS ts, count() AS cnt
             FROM clif_logs.triage_scores
             WHERE timestamp >= now() - INTERVAL 24 HOUR
             GROUP BY ts
           ) t ON t.ts = hours.h
           LEFT JOIN (
             SELECT toStartOfHour(started_at) AS ts, count() AS cnt
             FROM clif_logs.hunter_investigations
             WHERE started_at >= now() - INTERVAL 24 HOUR
             GROUP BY ts
           ) hu ON hu.ts = hours.h
           LEFT JOIN (
             SELECT toStartOfHour(started_at) AS ts, count() AS cnt
             FROM clif_logs.verifier_results
             WHERE started_at >= now() - INTERVAL 24 HOUR
             GROUP BY ts
           ) v ON v.ts = hours.h
           ORDER BY hours.h ASC`
        );
        performanceTrends = trendRes.data.map((r) => ({
          hour: r.hour,
          triage: Number(r.triage) || 0,
          hunter: Number(r.hunter) || 0,
          verifier: Number(r.verifier) || 0,
        }));
      } catch { /* no data */ }

      // Agent confidence — real average confidence scores
      let agentConfidence = { triage: 0, hunter: 0, verifier: 0 };
      try {
        const confRes = await queryClickHouse<{ triage_conf: string; hunter_conf: string; verifier_conf: string }>(
          `SELECT
             toString((SELECT avg(agreement) FROM clif_logs.triage_scores WHERE agreement > 0)
               ) AS triage_conf,
             toString((SELECT avg(confidence) FROM clif_logs.hunter_investigations WHERE confidence > 0)
               ) AS hunter_conf,
             toString((SELECT avg(confidence) FROM clif_logs.verifier_results WHERE confidence > 0)
               ) AS verifier_conf`
        );
        const r = confRes.data[0];
        if (r) {
          agentConfidence.triage = Number(r.triage_conf) || 0;
          agentConfidence.hunter = Number(r.hunter_conf) || 0;
          agentConfidence.verifier = Number(r.verifier_conf) || 0;
        }
      } catch { /* fallback zeros */ }
      // If agreement is 0 (not populated), use combined_score distribution as a proxy
      if (agentConfidence.triage === 0) {
        try {
          const scoreRes = await queryClickHouse<{ avg_score: string }>(
            `SELECT toString(1.0 - avg(combined_score)) AS avg_score FROM clif_logs.triage_scores`
          );
          agentConfidence.triage = Number(scoreRes.data[0]?.avg_score) || 0;
        } catch { /* keep 0 */ }
      }

      // XAI Feature Importance from XAI service
      let xaiFeatures: Array<{ feature: string; importance: number }> = [];
      try {
        const xaiRes = await fetch(`${AI_SERVICE_URL}/model/features`, {
          cache: "no-store",
          signal: AbortSignal.timeout(5000),
        });
        if (xaiRes.ok) {
          const xaiData = await xaiRes.json();
          xaiFeatures = (xaiData.features || [])
            .slice(0, 8)
            .map((f: { display_name?: string; feature?: string; importance?: number }) => ({
              feature: f.display_name || f.feature || "unknown",
              importance: Number(f.importance) || 0,
            }));
        }
      } catch { /* no XAI data */ }

      // Model metrics — precision/recall from verifier data
      let modelMetrics = { recall: 0, precision: 0 };
      try {
        const mRes = await queryClickHouse<{ escalated: string; tp: string; fp: string; verified: string }>(
          `SELECT
             toString((SELECT count() FROM clif_logs.triage_scores WHERE action = 'escalate')) AS escalated,
             toString((SELECT countIf(verdict = 'true_positive') FROM clif_logs.verifier_results)) AS tp,
             toString((SELECT countIf(verdict = 'false_positive') FROM clif_logs.verifier_results)) AS fp,
             toString((SELECT count() FROM clif_logs.verifier_results)) AS verified`
        );
        const r = mRes.data[0];
        if (r) {
          const tp = Number(r.tp) || 0;
          const fp = Number(r.fp) || 0;
          const escalated = Number(r.escalated) || 0;
          const verified = Number(r.verified) || 0;
          modelMetrics.precision = verified > 0 ? tp / verified : 0;
          modelMetrics.recall = escalated > 0 ? tp / escalated : 0;
        }
      } catch { /* zeros */ }

      return {
        agents,
        total_agents: agents.length,
        active_agents: agents.filter((a) => a.status === "active").length,
        investigations,
        pipeline,
        performanceTrends,
        agentConfidence,
        xaiFeatures,
        modelMetrics,
      };
    });

    return NextResponse.json(data);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "unknown";
    return NextResponse.json(
      { agents: [], total_agents: 0, investigations: [], error: msg },
      { status: 503 },
    );
  }
}
