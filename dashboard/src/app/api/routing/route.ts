import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import {
  DEFAULT_ROUTING_RULES,
  resolveChannels,
  type AlertSeverity,
  type FailedDelivery,
  type MaintenanceWindow,
  type RoutingRule,
} from "@/lib/routing";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

const RULES_KEY = "routing_rules_v1";
const MAINT_KEY = "maintenance_windows_v1";
const DLQ_KEY = "webhook_dlq_v1";
const TTL = 86_400 * 365;

async function readJson<T>(key: string, fallback: T): Promise<T> {
  try {
    const raw = await getStateStore().get(stateKey("cache", key));
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const [rules, maintenanceWindows, failedDeliveries] = await Promise.all([
    readJson<RoutingRule[]>(RULES_KEY, DEFAULT_ROUTING_RULES),
    readJson<MaintenanceWindow[]>(MAINT_KEY, []),
    readJson<FailedDelivery[]>(DLQ_KEY, []),
  ]);
  return NextResponse.json({
    rules,
    maintenance_windows: maintenanceWindows,
    failed_deliveries: failedDeliveries,
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  if (body?.action === "simulate") {
    const rules = await readJson<RoutingRule[]>(RULES_KEY, DEFAULT_ROUTING_RULES);
    const windows = await readJson<MaintenanceWindow[]>(MAINT_KEY, []);
    const severity = (body?.severity || "high") as AlertSeverity;
    return NextResponse.json(
      resolveChannels({ severity, category: body?.category, hostname: body?.hostname }, rules, windows),
    );
  }

  if (body?.action === "add_maintenance") {
    const name = typeof body?.name === "string" ? body.name.trim() : "";
    if (!name || !body?.starts_at || !body?.ends_at) {
      return NextResponse.json({ error: "name, starts_at, and ends_at required" }, { status: 400 });
    }
    const windows = await readJson<MaintenanceWindow[]>(MAINT_KEY, []);
    const item: MaintenanceWindow = {
      id: `mw-${crypto.randomBytes(4).toString("hex")}`,
      name,
      hosts: Array.isArray(body?.hosts) && body.hosts.length ? body.hosts.map(String) : ["*"],
      startsAt: String(body.starts_at),
      endsAt: String(body.ends_at),
      reason: String(body?.reason || "").slice(0, 200),
    };
    windows.unshift(item);
    await getStateStore().set(stateKey("cache", MAINT_KEY), JSON.stringify(windows.slice(0, 100)), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "routing.maintenance.create",
      target: item.id,
      outcome: "executed",
    });
    return NextResponse.json({ maintenance_window: item }, { status: 201 });
  }

  if (body?.action === "save_rules" && Array.isArray(body?.rules)) {
    const clean = (body.rules as RoutingRule[]).slice(0, 50);
    await getStateStore().set(stateKey("cache", RULES_KEY), JSON.stringify(clean), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "routing.rules.update",
      target: "routing_matrix",
      outcome: "executed",
      metadata: { count: clean.length },
    });
    return NextResponse.json({ ok: true, count: clean.length });
  }

  return NextResponse.json({ error: "Unsupported action" }, { status: 400 });
}
