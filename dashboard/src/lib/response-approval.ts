import { createHash } from "node:crypto";
import { RestRedisStateStore, getStateStore } from "./state-store";
import { queryClickHouse } from "./clickhouse";
import { emitAuditEvent } from "./audit";
import type { SessionPayload } from "./session";
import type { PlaybookActionType } from "./soar";

// This additional gate can only restrict reviewed targets. It cannot make a
// protected or unclassified target eligible for dispatch.
export async function approvalGate(session: SessionPayload, action: PlaybookActionType,
  target: string, incident: unknown, reason: unknown, dryRun: boolean): Promise<string | null> {
  if (action !== "block_ip" && action !== "block_user") return null;
  const audit = { actor: session.sub, role: session.role, action: "soar.approval", target,
    investigationId: typeof incident === "string" ? incident : undefined };
  try {
    const key = action + ":" + target;
    const tagged = (process.env.CUTOS_SOAR_DUAL || "").split(",").includes(key);
    let traffic = false;
    if (process.env.CUTOS_SOAR_TRAFFIC === "true") {
      const predicate = action === "block_ip" ? "ip_address=toIPv4({target:String})" : "user_id={target:String}";
      const result = await queryClickHouse<{ healthy: string; affected: string }>(
        `SELECT count() AS healthy, countIf(${predicate}) AS affected FROM raw_logs
         WHERE timestamp >= now() - INTERVAL 15 MINUTE AND timestamp <= now()
           AND toUInt16OrZero(metadata['status']) BETWEEN 200 AND 399
         SETTINGS max_execution_time=2, max_threads=2, max_rows_to_read=2000000`, { target });
      const total = Number(result.data[0]?.healthy), count = Number(result.data[0]?.affected);
      if (!Number.isSafeInteger(total) || !Number.isSafeInteger(count) || total <= 0 || count < 0 || count > total)
        throw new Error("No reliable traffic baseline");
      traffic = count / total >= 0.4;
    }
    if (!traffic && !tagged) return null;
    const required = (traffic ? "At least 40% of recent successful HTTP events affected. " : "") +
      "Two distinct federated analysts must approve the same investigation within five minutes";
    if (dryRun) return required;
    if (!session.issuer || typeof incident !== "string" || !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(incident)
        || (reason != null && typeof reason !== "string")) {
      emitAuditEvent({ ...audit, outcome: "denied" });
      return required;
    }
    const store = getStateStore();
    if (!(store instanceof RestRedisStateStore)) throw new Error("Shared approval state required");
    const digest = createHash("sha256").update(JSON.stringify([process.env.CUTOS_STATE_NAMESPACE,
      session.tenant, session.issuer, process.env.SECUREBANK_URL, key, incident, reason ?? ""])).digest("hex");
    const granted = await store.approvePair("cutos:approval:" + digest, session.sub);
    emitAuditEvent({ ...audit, outcome: granted ? "allowed" : "denied", metadata: { digest, traffic, tagged } });
    return granted ? null : required;
  } catch {
    emitAuditEvent({ ...audit, outcome: "failed" });
    return "Cannot verify traffic or shared approval state";
  }
}
