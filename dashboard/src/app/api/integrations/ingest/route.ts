import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

const ALLOWED_KINDS = new Set([
  "fim",
  "host_inventory",
  "vulnerability",
  "sca_assessment",
  "rootcheck",
  "malware_yara",
  "malware_clamav",
  "suricata_eve",
  "zeek",
  "agentless_poll",
  "command_diff",
]);

interface NormalizedSensorEvent {
  id: string;
  kind: string;
  hostname: string;
  summary: string;
  severity: "low" | "medium" | "high" | "critical";
  ja4?: string;
  sha256?: string;
  received_at: string;
  payload: Record<string, unknown>;
}

const KEY = "sensor_integration_events_v1";
const TTL = 86_400 * 30;

async function loadEvents(): Promise<NormalizedSensorEvent[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", KEY));
    return raw ? (JSON.parse(raw) as NormalizedSensorEvent[]) : [];
  } catch {
    return [];
  }
}

export async function GET(req: NextRequest) {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const kind = req.nextUrl.searchParams.get("kind") || "all";
  const events = await loadEvents();
  const filtered = kind === "all" ? events : events.filter((e) => e.kind === kind);
  return NextResponse.json({
    supported_kinds: Array.from(ALLOWED_KINDS),
    total: events.length,
    events: filtered.slice(0, 100),
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const kind = typeof body?.kind === "string" ? body.kind.trim().toLowerCase() : "";
  if (!ALLOWED_KINDS.has(kind)) {
    return NextResponse.json({ error: `Unsupported integration kind: ${kind}` }, { status: 400 });
  }
  const payload = body?.payload && typeof body.payload === "object" ? (body.payload as Record<string, unknown>) : null;
  if (!payload) {
    return NextResponse.json({ error: "payload JSON object is required" }, { status: 400 });
  }

  const hostname = String(payload.hostname || payload.host || payload.src_ip || "unknown").slice(0, 128);
  const summary = String(
    payload.signature || payload.path || payload.rule || payload.cve_id || payload.event_type || payload.policy_id || kind,
  ).slice(0, 240);
  const rawSev = String(payload.severity || "medium").toLowerCase();
  const severity: NormalizedSensorEvent["severity"] =
    rawSev === "critical" || rawSev === "high" || rawSev === "low" ? rawSev : "medium";
  const tlsObj = (payload.tls as Record<string, unknown> | undefined) || undefined;
  const ja4 = typeof payload.ja4 === "string" ? payload.ja4 : typeof tlsObj?.ja4 === "string" ? tlsObj.ja4 : undefined;
  const sha256 = typeof payload.sha256 === "string" ? payload.sha256 : typeof payload.file_sha256 === "string" ? payload.file_sha256 : undefined;

  const event: NormalizedSensorEvent = {
    id: `sns-${crypto.randomBytes(4).toString("hex")}`,
    kind,
    hostname,
    summary,
    severity,
    ja4,
    sha256,
    received_at: new Date().toISOString(),
    payload,
  };
  const events = await loadEvents();
  events.unshift(event);
  await getStateStore().set(stateKey("cache", KEY), JSON.stringify(events.slice(0, 500)), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "integrations.sensor.ingest",
    target: kind,
    outcome: "executed",
    metadata: { hostname },
  });
  return NextResponse.json({ event }, { status: 201 });
}
