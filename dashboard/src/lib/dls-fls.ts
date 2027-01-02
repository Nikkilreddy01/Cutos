/**
 * Document-Level Security (DLS) & Field-Level Security (FLS) helpers.
 * Generates ClickHouse row-policy DDL and applies runtime field masking per role.
 */

export type RoleName = "read_only" | "auditor" | "analyst" | "admin";

export interface DlsFlsPolicy {
  id: string;
  table: "raw_logs" | "security_events" | "process_events" | "network_events";
  role: RoleName;
  rowFilterSql: string;
  maskedFields: string[];
}

const SAFE_IDENT_RE = /^[a-z0-9_]{1,64}$/;
const ALLOWED_FILTER_RE = /^[a-zA-Z0-9_.'\s=!<>(),%-]{1,200}$/;

export function buildClickHouseRowPolicyDdl(policy: DlsFlsPolicy): string {
  if (!SAFE_IDENT_RE.test(policy.id)) {
    throw new Error("Invalid policy id (lowercase letters, digits, underscores only)");
  }
  if (!ALLOWED_FILTER_RE.test(policy.rowFilterSql) || /;|--/.test(policy.rowFilterSql)) {
    throw new Error("Invalid row filter expression");
  }
  return `CREATE ROW POLICY IF NOT EXISTS cutos_${policy.id} ON clif_logs.${policy.table} FOR SELECT USING ${policy.rowFilterSql} TO ${policy.role};`;
}

export function applyFieldMask(
  row: Record<string, unknown>,
  role: RoleName,
  maskedFields: string[],
): Record<string, unknown> {
  if (role === "admin" || maskedFields.length === 0) return row;
  const masked = new Set(maskedFields);
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(row)) {
    out[key] = masked.has(key) ? "[REDACTED]" : val;
  }
  return out;
}
