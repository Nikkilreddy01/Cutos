import { NextResponse } from "next/server";
import { cached } from "@/lib/cache";

const AI_SERVICE_URL = process.env.AI_SERVICE_URL || "http://localhost:8200";

/**
 * GET /api/ai/leaderboard — Build leaderboard from XAI status metrics
 */
export async function GET() {
  try {
    const data = await cached("ai:leaderboard", 30_000, async () => {
      const res = await fetch(`${AI_SERVICE_URL}/xai/status`, {
        cache: "no-store",
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new Error(`AI service returned ${res.status}`);
      const xai = await res.json();
      const m = xai.metrics ?? {};
      return {
        binary: [
          {
            name: xai.model_types?.binary ?? "LightGBM",
            accuracy: m.accuracy ?? 0,
            precision: m.precision ?? 0,
            recall: m.recall ?? 0,
            f1: m.f1 ?? 0,
            roc_auc: m.roc_auc ?? m.f1 ?? 0,
          },
        ],
        multiclass: [],
      };
    });
    return NextResponse.json(data);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "AI service unreachable";
    return NextResponse.json({ error: msg }, { status: 503 });
  }
}
