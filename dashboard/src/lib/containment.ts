import { randomUUID } from "node:crypto";
import { getStateStore, stateKey } from "./state-store";
import { emitAuditEvent } from "./audit";
import type { SessionPayload } from "./session";
import { isIPv4 } from "node:net";
import { queryClickHouse } from "./clickhouse";

export function protectedTarget(kind: "ip" | "user", value: string) {
  const protectedValues = (process.env.CUTOS_PROTECTED_TARGETS || "")
    .toLowerCase()
    .split(",")
    .map((s) => s.trim());
  if (
    typeof value !== "string" ||
    !value ||
    protectedValues.includes(value.toLowerCase())
  )
    return true;
  if (kind === "user") {
    return (
      !/^[a-z0-9._@-]{1,128}$/i.test(value) ||
      [
        "root",
        "admin",
        "administrator",
        "cutos",
        "clif",
        process.env.CUTOS_AUTH_USER,
        process.env.CLIF_AUTH_USER,
      ].some((user) => user?.toLowerCase() === value.toLowerCase())
    );
  }
  if (!isIPv4(value)) return true;
  const [a, b] = value.split(".").map(Number);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"].includes(value)
  );
}

export async function assessTarget(kind: "ip" | "user", target: string) {
  if (protectedTarget(kind, target))
    return { blocked: true, reason: "Protected or invalid target" };
  const column = kind === "ip" ? "source_ip" : "user_id";
  try {
    const { data } = await queryClickHouse<{
      allowed: number;
      total: string;
      affected: string;
    }>(
      `
      SELECT (SELECT count() FROM allowlist WHERE active AND (expires_at IS NULL OR expires_at>now())
        AND entry_type={kind:String} AND entry_value={target:String}) AS allowed,
        count() AS total, countIf(${column}={target:String}) AS affected
      FROM triage_scores WHERE timestamp>=now()-INTERVAL 15 MINUTE AND action='discard'
      SETTINGS max_execution_time=2, max_rows_to_read=2000000`,
      { kind, target },
    );
    const row = data[0];
    const share = Number(row.affected) / Number(row.total);
    if (Number(row.allowed) > 0 || !Number.isFinite(share) || share >= 0.1) {
      return {
        blocked: true,
        reason: "Active exception, insufficient evidence or high traffic share",
        share,
      };
    }
    return { blocked: false, share };
  } catch {
    return { blocked: true, reason: "Impact query unavailable" };
  }
}

type Kind = "ip" | "user";
type Request = {
  action?: unknown;
  ip?: unknown;
  username?: unknown;
  reason?: unknown;
  investigation_id?: unknown;
  lease_seconds?: unknown;
  dry_run?: unknown;
  approval_id?: unknown;
  decision?: unknown;
};

const endpoints = {
  ip: { block: "block-ip", unblock: "unblock-ip", list: "blocked-ips" },
  user: { block: "block", unblock: "unblock", list: "blocked-users" },
};

async function adapter(
  kind: Kind,
  action: "block" | "unblock" | "list",
  payload?: Record<string, unknown>,
) {
  const token = process.env.CUTOS_SOAR_TOKEN;
  const base = process.env.SECUREBANK_URL;
  if (!base || !token || token.length < 32)
    throw new Error("Response adapter disabled");
  const result = await fetch(new URL("/api/" + endpoints[kind][action], base), {
    method: payload ? "POST" : "GET",
    cache: "no-store",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: payload ? JSON.stringify(payload) : undefined,
  });
  if (!result.ok) throw new Error("Adapter failed");
  return result.json();
}

export function listBlocks(kind: Kind) {
  return adapter(kind, "list");
}

export async function respond(
  kind: Kind,
  body: Request,
  session: SessionPayload,
  playbook = "direct",
) {
  const action = body.action ?? "block";
  const target = kind === "ip" ? body.ip : body.username;
  const lease = body.lease_seconds ?? 7200;
  const reason = body.reason ?? "Investigation response";
  const investigation = body.investigation_id ?? "";
  if (
    typeof target !== "string" ||
    !target ||
    target.length > 128 ||
    (action !== "block" && action !== "unblock") ||
    typeof reason !== "string" ||
    reason.length > 512 ||
    typeof investigation !== "string" ||
    investigation.length > 128 ||
    typeof lease !== "number" ||
    !Number.isInteger(lease) ||
    lease < 60 ||
    lease > 7200
  ) {
    return { mode: "invalid", error: "Invalid target, action or lease" };
  }
  const record = {
    actor: session.sub,
    role: session.role,
    action: `response.${kind}.${action}`,
    target,
    investigationId: investigation,
  };
  const impact =
    action === "block" ? await assessTarget(kind, target) : undefined;
  const enabled =
    process.env.CUTOS_SOAR_DEMO_EXECUTION === "true" &&
    !!process.env.SECUREBANK_URL &&
    (process.env.CUTOS_SOAR_TOKEN?.length ?? 0) >= 32;
  if (!enabled || body.dry_run !== false || impact?.blocked) {
    emitAuditEvent({
      ...record,
      outcome: "dry_run",
      metadata: { impact, lease },
    });
    return {
      mode: "dry_run",
      can_request: enabled,
      impact,
      lease_seconds: lease,
      error: "Preview only. No action was dispatched.",
    };
  }
  const store = getStateStore();
  const intent = JSON.stringify([
    session.tenant,
    session.issuer,
    playbook,
    kind,
    action,
    target,
    lease,
    reason,
    investigation,
  ]);
  if (body.approval_id === undefined) {
    const id = randomUUID();
    await store.set(
      stateKey("approval", id),
      JSON.stringify({ intent, actor: session.sub }),
      300,
    );
    emitAuditEvent({
      ...record,
      outcome: "allowed",
      metadata: { stage: "requested", lease },
    });
    return {
      mode: "awaiting_approval",
      impact,
      approval_id: id,
      expires_in: 300,
    };
  }
  function denied() {
    emitAuditEvent({ ...record, outcome: "denied" });
    return {
      mode: "denied",
      error: "Approval missing, expired, rejected or mismatched",
    };
  }
  if (typeof body.approval_id !== "string" || body.approval_id.length !== 36)
    return denied();
  const key = stateKey("approval", body.approval_id);
  const saved = await store.get(key);
  if (!saved) return denied();
  const pending = JSON.parse(saved);
  if (
    pending.intent !== intent ||
    pending.actor === session.sub ||
    !["approve", "deny"].includes(String(body.decision))
  )
    return denied();
  // GETDEL elects a single executor even if two replicas see the same pending request.
  if ((await store.take(key)) !== saved || body.decision !== "approve")
    return denied();
  const metadata = { requested_by: pending.actor, lease, playbook };
  try {
    const result = await adapter(kind, action, {
      [kind === "ip" ? "ip" : "username"]: target,
      reason,
      investigation_id: investigation,
      blocked_by: session.sub,
      lease_seconds: lease,
    });
    if (
      action === "block"
        ? result.status !== "blocked" || !result.expires_at
        : !["unblocked", "not_blocked"].includes(result.status)
    )
      throw new Error();
    emitAuditEvent({
      ...record,
      outcome: "executed",
      metadata: { ...metadata, expires_at: result.expires_at },
    });
    return {
      status: result.status,
      expires_at: result.expires_at,
      mode: "execute",
      impact,
    };
  } catch {
    emitAuditEvent({ ...record, outcome: "failed", metadata });
    return {
      mode: "failed",
      error:
        "Adapter did not confirm the action. Check target state before retrying.",
    };
  }
}
