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
let lastHash = GENESIS_HASH;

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
 * by Vector/ClickHouse and anchoring by merkle-service.
 */
export function emitAuditEvent(input: AuditEventInput): AuditEvent {
  const event = buildAuditEvent(input, lastHash);
  lastHash = event.eventHash;
  console.log(JSON.stringify({ stream: "cutos_audit", ...event }));
  return event;
}
