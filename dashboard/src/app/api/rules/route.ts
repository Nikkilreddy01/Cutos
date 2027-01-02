import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { listAllRules, saveRuleOverride, type RuleSeverity } from "@/lib/rules";

export const dynamic = "force-dynamic";

const ALLOWED_SEVERITIES = new Set<RuleSeverity>(["informational", "low", "medium", "high", "critical"]);

/**
 * GET /api/rules — Browse local + community Sigma rules merged with local overrides.
 */
export async function GET(req: NextRequest) {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;

  const q = (req.nextUrl.searchParams.get("q") || "").trim().toLowerCase();
  const source = req.nextUrl.searchParams.get("source") || "all";
  const severity = req.nextUrl.searchParams.get("severity") || "all";
  const enabledOnly = req.nextUrl.searchParams.get("enabled") === "true";

  const { rules, rulesetDigest } = await listAllRules();
  const filtered = rules.filter((r) => {
    if (source !== "all" && r.source !== source) return false;
    if (severity !== "all" && r.severity !== severity) return false;
    if (enabledOnly && !r.enabled) return false;
    if (q) {
      const hay = `${r.id} ${r.title} ${r.category} ${r.techniques.join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return NextResponse.json({
    total: rules.length,
    filtered: filtered.length,
    enabled_count: rules.filter((r) => r.enabled).length,
    overridden_count: rules.filter((r) => r.overridden).length,
    ruleset_digest: rulesetDigest,
    rules: filtered,
  });
}

/**
 * PUT /api/rules — Update local override for a single rule without modifying upstream files.
 */
export async function PUT(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;

  try {
    const body = await req.json();
    const id = typeof body?.id === "string" ? body.id.trim() : "";
    if (!id || id.length > 128) {
      return NextResponse.json({ error: "Valid rule id required" }, { status: 400 });
    }

    const severity =
      typeof body?.severity === "string" && ALLOWED_SEVERITIES.has(body.severity as RuleSeverity)
        ? (body.severity as RuleSeverity)
        : undefined;

    await saveRuleOverride(id, {
      enabled: typeof body?.enabled === "boolean" ? body.enabled : undefined,
      severity,
      note: typeof body?.note === "string" ? body.note : undefined,
      exceptions: Array.isArray(body?.exceptions) ? body.exceptions : undefined,
      updatedBy: auth.sub,
    });

    const { rulesetDigest } = await listAllRules();
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "rules.override.update",
      target: id,
      outcome: "executed",
      metadata: { enabled: body?.enabled, severity },
    });

    return NextResponse.json({ ok: true, id, ruleset_digest: rulesetDigest });
  } catch (err) {
    const detail = err instanceof Error ? err.message : "Invalid request";
    return NextResponse.json({ error: "Failed to save override", detail }, { status: 400 });
  }
}
