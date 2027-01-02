import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { applyFieldMask, buildClickHouseRowPolicyDdl, type DlsFlsPolicy, type RoleName } from "@/lib/dls-fls";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

const POLICIES_KEY = "dls_fls_policies_v1";
const VALID_TABLES = new Set<DlsFlsPolicy["table"]>(["raw_logs", "security_events", "process_events", "network_events"]);
const VALID_ROLES = new Set<RoleName>(["read_only", "auditor", "analyst", "admin"]);
const TTL = 86_400 * 365;

async function loadPolicies(): Promise<DlsFlsPolicy[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", POLICIES_KEY));
    return raw ? (JSON.parse(raw) as DlsFlsPolicy[]) : [];
  } catch {
    return [];
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const policies = await loadPolicies();
  return NextResponse.json({
    policies: policies.map((p) => {
      let ddl = "";
      try {
        ddl = buildClickHouseRowPolicyDdl(p);
      } catch {
        ddl = "-- invalid policy";
      }
      return { ...p, ddl };
    }),
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  try {
    const table = VALID_TABLES.has(body?.table) ? (body.table as DlsFlsPolicy["table"]) : "security_events";
    const role: RoleName = VALID_ROLES.has(body?.role) ? body.role : "auditor";
    const policy: DlsFlsPolicy = {
      id: String(body?.id || "").trim(),
      table,
      role,
      rowFilterSql: String(body?.row_filter_sql || "").trim(),
      maskedFields: Array.isArray(body?.masked_fields)
        ? body.masked_fields.map((f: unknown) => String(f).trim()).filter(Boolean).slice(0, 30)
        : [],
    };
    const ddl = buildClickHouseRowPolicyDdl(policy);
    const samplePreview = applyFieldMask(
      { user_id: "alice", ip_address: "203.0.113.5", message: "login ok", severity: 2 },
      role,
      policy.maskedFields,
    );
    const existing = await loadPolicies();
    const next = [policy, ...existing.filter((p) => p.id !== policy.id)].slice(0, 100);
    await getStateStore().set(stateKey("cache", POLICIES_KEY), JSON.stringify(next), TTL);
    emitAuditEvent({ actor: auth.sub, role: auth.role, action: "security.dls_fls.upsert", target: policy.id, outcome: "executed" });
    return NextResponse.json({ policy, ddl, sample_preview: samplePreview }, { status: 201 });
  } catch (err) {
    return NextResponse.json({ error: err instanceof Error ? err.message : "Invalid DLS/FLS policy" }, { status: 400 });
  }
}
