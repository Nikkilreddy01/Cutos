import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface RoleMappingRule {
  id: string;
  idp_group: string;
  cutos_role: "read_only" | "auditor" | "analyst" | "admin";
  tenant: string;
}

const ROLE_MAP_KEY = "idp_role_mappings_v1";
const VALID_ROLES = new Set<RoleMappingRule["cutos_role"]>(["read_only", "auditor", "analyst", "admin"]);
const TTL = 86_400 * 365;

const DEFAULT_ROLE_MAPPINGS: RoleMappingRule[] = [
  { id: "rm-1", idp_group: "soc-admins", cutos_role: "admin", tenant: "default" },
  { id: "rm-2", idp_group: "soc-analysts", cutos_role: "analyst", tenant: "default" },
  { id: "rm-3", idp_group: "security-auditors", cutos_role: "auditor", tenant: "default" },
];

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  try {
    const raw = await getStateStore().get(stateKey("cache", ROLE_MAP_KEY));
    const mappings: RoleMappingRule[] = raw ? JSON.parse(raw) : DEFAULT_ROLE_MAPPINGS;
    return NextResponse.json({ mappings });
  } catch {
    return NextResponse.json({ mappings: DEFAULT_ROLE_MAPPINGS });
  }
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  if (body?.action === "validate_config") {
    const raw = typeof body?.content === "string" ? body.content : "";
    const format = body?.format === "json" ? "json" : "yaml";
    if (!raw.trim() || raw.length > 65_536) {
      return NextResponse.json({ valid: false, errors: ["Supply 1 to 65,536 characters"] }, { status: 400 });
    }
    const errors: string[] = [];
    const warnings: string[] = [];
    if (format === "json") {
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== "object") {
          errors.push("Top-level JSON value must be an object or array.");
        }
      } catch (err) {
        errors.push(err instanceof Error ? err.message : "Invalid JSON syntax");
      }
    } else {
      const lines: string[] = raw.split("\n");
      let inBlock = false;
      lines.forEach((line: string, idx: number) => {
        if (/\t/.test(line) && !/^\s*#/.test(line)) {
          errors.push(`Line ${idx + 1}: tabs are invalid in YAML indentation`);
        }
        if (/:\s*\|[-+]?\s*$/.test(line)) inBlock = true;
        else if (inBlock && /^\S/.test(line)) inBlock = false;
        if (!inBlock && /^\s*(password|secret|api_key|token)\s*:\s*['"]?[A-Za-z0-9+/=_-]{16,}/i.test(line)) {
          warnings.push(`Line ${idx + 1}: looks like a literal secret — use env/Secret Manager reference`);
        }
      });
    }
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "config.validate",
      target: format,
      outcome: errors.length ? "denied" : "executed",
    });
    return NextResponse.json({ valid: errors.length === 0, errors, warnings });
  }

  if (body?.action === "save_role_mappings" && Array.isArray(body?.mappings)) {
    if (auth.role !== "admin") {
      return NextResponse.json({ error: "Admin role required to update role mappings" }, { status: 403 });
    }
    const clean: RoleMappingRule[] = (body.mappings as Array<Record<string, unknown>>)
      .slice(0, 50)
      .map((item, idx) => ({
        id: typeof item.id === "string" && item.id ? item.id.slice(0, 32) : `rm-${idx + 1}`,
        idp_group: String(item.idp_group || "").trim().slice(0, 128),
        cutos_role: VALID_ROLES.has(item.cutos_role as RoleMappingRule["cutos_role"])
          ? (item.cutos_role as RoleMappingRule["cutos_role"])
          : "read_only",
        tenant: String(item.tenant || "default").trim().slice(0, 64),
      }))
      .filter((r) => r.idp_group.length > 0);
    await getStateStore().set(stateKey("cache", ROLE_MAP_KEY), JSON.stringify(clean), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "auth.role_mappings.update",
      target: "oidc_groups",
      outcome: "executed",
      metadata: { count: clean.length },
    });
    return NextResponse.json({ mappings: clean });
  }

  return NextResponse.json({ error: "Unsupported action" }, { status: 400 });
}
