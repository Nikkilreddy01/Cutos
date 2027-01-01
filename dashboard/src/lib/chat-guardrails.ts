/**
 * Guardrails for LLM-assisted analyst chat queries against ClickHouse.
 * Enforces read-only queries, rejects dangerous keywords, and clamps row limits.
 */

const FORBIDDEN_SQL_RE =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|RENAME|GRANT|REVOKE|OPTIMIZE|SYSTEM|ATTACH|DETACH|KILL)\b/i;

const LIMIT_RE = /\bLIMIT\s+(\d+)\b/i;

export const MAX_PROMPT_LENGTH = 2000;
export const DEFAULT_ROW_LIMIT = 100;
export const MAX_ROW_LIMIT = 500;

export interface GuardrailResult {
  allowed: boolean;
  reason?: string;
  sanitizedSql?: string;
}

export function validateAnalystPrompt(prompt: unknown): {
  valid: boolean;
  reason?: string;
  cleaned?: string;
} {
  if (typeof prompt !== "string") {
    return { valid: false, reason: "Prompt must be a string" };
  }
  const cleaned = prompt.trim();
  if (!cleaned) {
    return { valid: false, reason: "Prompt cannot be empty" };
  }
  if (cleaned.length > MAX_PROMPT_LENGTH) {
    return {
      valid: false,
      reason: `Prompt exceeds maximum length of ${MAX_PROMPT_LENGTH} characters`,
    };
  }
  return { valid: true, cleaned };
}

export function enforceReadOnlySql(
  sql: string,
  maxRows: number = MAX_ROW_LIMIT,
): GuardrailResult {
  const trimmed = sql.trim().replace(/;+$/, "").trim();
  if (!trimmed) {
    return { allowed: false, reason: "Empty SQL query" };
  }
  if (trimmed.includes(";")) {
    return { allowed: false, reason: "Multiple SQL statements are not allowed" };
  }
  if (!/^(SELECT|WITH)\b/i.test(trimmed)) {
    return { allowed: false, reason: "Only read-only SELECT/WITH queries are allowed" };
  }
  if (FORBIDDEN_SQL_RE.test(trimmed)) {
    return { allowed: false, reason: "Query contains forbidden write/admin keyword" };
  }

  const limitMatch = LIMIT_RE.exec(trimmed);
  if (limitMatch) {
    const requested = Number.parseInt(limitMatch[1], 10);
    const clamped = Math.min(Math.max(1, requested), maxRows);
    return {
      allowed: true,
      sanitizedSql: trimmed.replace(LIMIT_RE, `LIMIT ${clamped}`),
    };
  }

  return {
    allowed: true,
    sanitizedSql: `${trimmed} LIMIT ${Math.min(DEFAULT_ROW_LIMIT, maxRows)}`,
  };
}

export function formatCitations(
  sources: Array<{ table: string; window?: string; rowCount?: number }>,
): string[] {
  return sources.map((src) => {
    const parts = [src.table];
    if (src.window) parts.push(src.window);
    if (typeof src.rowCount === "number") parts.push(`${src.rowCount} rows`);
    return parts.join(" · ");
  });
}
