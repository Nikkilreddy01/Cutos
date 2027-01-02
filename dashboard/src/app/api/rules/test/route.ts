import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth";
import { listAllRules, testEventAgainstRules } from "@/lib/rules";

export const dynamic = "force-dynamic";

const MAX_EVENT_BYTES = 32_768;

/**
 * POST /api/rules/test — Paste-a-log rule test sandbox (wazuh-logtest equivalent).
 */
export async function POST(req: NextRequest) {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;

  try {
    const rawText = await req.text();
    if (rawText.length > MAX_EVENT_BYTES) {
      return NextResponse.json({ error: "Payload exceeds 32 KiB limit" }, { status: 413 });
    }
    const body = JSON.parse(rawText);
    const event = body?.event;
    if (!event || typeof event !== "object" || Array.isArray(event)) {
      return NextResponse.json({ error: "event JSON object required" }, { status: 400 });
    }

    const { rules, rulesetDigest } = await listAllRules();
    const includeDisabled = body?.include_disabled === true;
    const pool = includeDisabled ? rules.map((r) => ({ ...r, enabled: true })) : rules;
    const matches = testEventAgainstRules(event as Record<string, unknown>, pool);

    return NextResponse.json({
      ruleset_digest: rulesetDigest,
      evaluated_rules: pool.filter((r) => r.enabled).length,
      match_count: matches.length,
      matches,
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : "Invalid JSON";
    return NextResponse.json({ error: "Rule test failed", detail }, { status: 400 });
  }
}
