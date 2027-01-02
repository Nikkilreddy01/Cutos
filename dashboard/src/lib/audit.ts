import crypto from "crypto";

export interface AuditEventInput {
  actor: string;
  role: string;
  action: string;
  target: string;
  outcome: "allowed" | "denied" | "executed" | "dry_run" | "failed";
  investigationId?: string;
  metadata?: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  timestamp: string;
  prevHash: string;
  eventHash: string;
}

const GENESIS_HASH = "0".repeat(64);
const MAX_RECENT_EVENTS = 500;
let lastHash = GENESIS_HASH;
const recentEvents: AuditEvent[] = [];

export function buildAuditEvent(
  input: AuditEventInput,
  prevHash: string = lastHash,
  timestamp: string = new Date().toISOString(),
): AuditEvent {
  const canonical = JSON.stringify({
    timestamp,
    prevHash,
    actor: input.actor,
    role: input.role,
    action: input.action,
    target: input.target,
    outcome: input.outcome,
    investigationId: input.investigationId ?? "",
    metadata: input.metadata ?? {},
  });
  const eventHash = crypto.createHash("sha256").update(canonical).digest("hex");
  return {
    ...input,
    timestamp,
    prevHash,
    eventHash,
  };
}

/**
 * Append a hash-chained audit event to structured stdout logs for ingestion
 * by Vector/ClickHouse and anchoring by merkle-service, plus a bounded ring
 * buffer so the /audit API can display recent events immediately.
 */
export function emitAuditEvent(input: AuditEventInput): AuditEvent {
  const event = buildAuditEvent(input, lastHash);
  lastHash = event.eventHash;
  recentEvents.unshift(event);
  if (recentEvents.length > MAX_RECENT_EVENTS) recentEvents.length = MAX_RECENT_EVENTS;
  console.log(JSON.stringify({ stream: "cutos_audit", ...event }));
  return event;
}

export function getRecentAuditEvents(filters?: {
  actor?: string;
  action?: string;
  outcome?: string;
  q?: string;
  limit?: number;
}): AuditEvent[] {
  const limit = Math.min(Math.max(1, filters?.limit ?? 100), MAX_RECENT_EVENTS);
  const q = (filters?.q || "").trim().toLowerCase();
  return recentEvents
    .filter((ev) => {
      if (filters?.actor && ev.actor !== filters.actor) return false;
      if (filters?.action && !ev.action.includes(filters.action)) return false;
      if (filters?.outcome && ev.outcome !== filters.outcome) return false;
      if (q && !`${ev.actor} ${ev.action} ${ev.target} ${ev.investigationId ?? ""}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    })
    .slice(0, limit);
}
