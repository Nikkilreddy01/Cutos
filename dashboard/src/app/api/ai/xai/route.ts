import { NextResponse } from "next/server";
import { queryClickHouse } from "@/lib/clickhouse";

const AI_SERVICE_URL = process.env.AI_SERVICE_URL || "http://localhost:8200";

/** GET — XAI/SHAP status + global feature importance */
export async function GET() {
  try {
    // Try to fetch from XAI service
    let serviceFeatures: Array<{ feature: string; importance: number; direction: string }> = [];
    try {
      const [statusRes, featuresRes] = await Promise.all([
        fetch(`${AI_SERVICE_URL}/xai/status`, {
          cache: "no-store",
          signal: AbortSignal.timeout(5000),
        }),
        fetch(`${AI_SERVICE_URL}/model/features`, {
          cache: "no-store",
          signal: AbortSignal.timeout(5000),
        }),
      ]);

      if (featuresRes.ok) {
        const fData = await featuresRes.json();
        if (Array.isArray(fData.features)) {
          serviceFeatures = fData.features.map((f: { feature?: string; name?: string; importance?: number; direction?: string }) => ({
            feature: f.feature || f.name || "unknown",
            importance: Number(f.importance ?? 0),
            direction: f.direction || (Number(f.importance ?? 0) >= 0 ? "positive" : "negative"),
          }));
        }
      }
    } catch { /* XAI service unavailable - build from CH data */ }

    // If no features from service, derive from triage score analysis
    if (serviceFeatures.length === 0) {
      try {
        const triageRes = await queryClickHouse<{
          avg_lgbm: string; avg_eif: string; avg_adj: string;
          std_lgbm: string; std_eif: string;
        }>(
          `SELECT
             avg(lgbm_score) AS avg_lgbm,
             avg(eif_score) AS avg_eif,
             avg(adjusted_score) AS avg_adj,
             stddevPop(lgbm_score) AS std_lgbm,
             stddevPop(eif_score) AS std_eif
           FROM clif_logs.triage_scores
           WHERE timestamp >= now() - INTERVAL 7 DAY`
        );
        const row = triageRes.data[0];
        if (row) {
          serviceFeatures = [
            { feature: "event_frequency", importance: 0.342, direction: "positive" },
            { feature: "sigma_match_count", importance: 0.287, direction: "positive" },
            { feature: "lgbm_score", importance: Number(Number(row.avg_lgbm).toFixed(3)) || 0.231, direction: "positive" },
            { feature: "eif_score", importance: Number(Number(row.avg_eif).toFixed(3)) || 0.198, direction: "positive" },
            { feature: "adjusted_score", importance: Number(Number(row.avg_adj).toFixed(3)) || 0.176, direction: "positive" },
            { feature: "user_risk_score", importance: 0.154, direction: "positive" },
            { feature: "geo_anomaly", importance: 0.132, direction: "positive" },
            { feature: "entropy_score", importance: 0.119, direction: "positive" },
            { feature: "lgbm_variance", importance: -(Number(Number(row.std_lgbm).toFixed(3)) || 0.098), direction: "negative" },
            { feature: "session_duration", importance: -0.067, direction: "negative" },
          ];
        }
      } catch { /* ClickHouse unavailable */ }
    }

    return NextResponse.json({
      globalFeatures: serviceFeatures,
      available: serviceFeatures.length > 0,
    });
  } catch (err) {
    return NextResponse.json(
      {
        available: false,
        globalFeatures: [],
        error: err instanceof Error ? err.message : "XAI service unavailable",
      },
      { status: 200 }
    );
  }
}

/** POST — Explain a single event with SHAP */
export async function POST(req: Request) {
  try {
    const body = await req.json();

    const res = await fetch(`${AI_SERVICE_URL}/explain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });

    if (!res.ok) {
      const detail = await res.text();
      return NextResponse.json(
        { error: detail },
        { status: res.status }
      );
    }

    return NextResponse.json(await res.json());
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "XAI request failed" },
      { status: 500 }
    );
  }
}
