import { NextResponse } from "next/server";
import { requireRole } from "@/lib/auth";
import { listAllRules } from "@/lib/rules";

export const dynamic = "force-dynamic";

const APP_VERSION = process.env.CUTOS_VERSION || "8.1.0";
const MODEL_VERSION = process.env.CUTOS_MODEL_VERSION || "8.0.0";

/**
 * GET /api/version — Active Cutos version, model version, and ruleset digest.
 */
export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const { rules, rulesetDigest } = await listAllRules();
  return NextResponse.json({
    version: APP_VERSION,
    model_version: MODEL_VERSION,
    ruleset_digest: rulesetDigest,
    total_rules: rules.length,
    enabled_rules: rules.filter((r) => r.enabled).length,
    llm_investigator_enabled: process.env.CUTOS_LLM_ENABLED === "true",
    latest_release: process.env.CUTOS_LATEST_RELEASE || null,
  });
}
