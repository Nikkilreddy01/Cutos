import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface WidgetConfig {
  id: string;
  title: string;
  metric: "events_24h" | "alerts_by_severity" | "top_mitre_techniques" | "top_sources" | "open_cases";
  size: "sm" | "md" | "lg";
}

interface DashboardLayout {
  id: string;
  name: string;
  widgets: WidgetConfig[];
  updated_by: string;
  updated_at: string;
}

const KEY = "custom_dashboards_v1";
const ALLOWED_METRICS = new Set<WidgetConfig["metric"]>([
  "events_24h",
  "alerts_by_severity",
  "top_mitre_techniques",
  "top_sources",
  "open_cases",
]);
const ALLOWED_SIZES = new Set<WidgetConfig["size"]>(["sm", "md", "lg"]);
const TTL = 86_400 * 365;

const DEFAULT_DASHBOARDS: DashboardLayout[] = [
  {
    id: "dash-default",
    name: "SOC Shift Overview",
    widgets: [
      { id: "w-1", title: "Events (24h)", metric: "events_24h", size: "sm" },
      { id: "w-2", title: "Alerts by Severity", metric: "alerts_by_severity", size: "md" },
      { id: "w-3", title: "Top MITRE Techniques", metric: "top_mitre_techniques", size: "lg" },
    ],
    updated_by: "system",
    updated_at: new Date().toISOString(),
  },
];

async function loadDashboards(): Promise<DashboardLayout[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", KEY));
    return raw ? (JSON.parse(raw) as DashboardLayout[]) : DEFAULT_DASHBOARDS;
  } catch {
    return DEFAULT_DASHBOARDS;
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  return NextResponse.json({ dashboards: await loadDashboards() });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const name = typeof body?.name === "string" ? body.name.trim().slice(0, 80) : "";
  if (!name || !Array.isArray(body?.widgets)) {
    return NextResponse.json({ error: "name and widgets[] required" }, { status: 400 });
  }
  const widgets: WidgetConfig[] = (body.widgets as Array<Record<string, unknown>>)
    .slice(0, 20)
    .map((w, idx) => ({
      id: typeof w.id === "string" && w.id ? w.id.slice(0, 32) : `w-${idx + 1}`,
      title: String(w.title || "Widget").slice(0, 64),
      metric: ALLOWED_METRICS.has(w.metric as WidgetConfig["metric"])
        ? (w.metric as WidgetConfig["metric"])
        : "events_24h",
      size: ALLOWED_SIZES.has(w.size as WidgetConfig["size"]) ? (w.size as WidgetConfig["size"]) : "md",
    }));

  const id = typeof body?.id === "string" && body.id.trim() ? body.id.trim().slice(0, 48) : `dash-${crypto.randomBytes(4).toString("hex")}`;
  const layout: DashboardLayout = {
    id,
    name,
    widgets,
    updated_by: auth.sub,
    updated_at: new Date().toISOString(),
  };
  const existing = await loadDashboards();
  const next = [layout, ...existing.filter((d) => d.id !== id)].slice(0, 50);
  await getStateStore().set(stateKey("cache", KEY), JSON.stringify(next), TTL);
  emitAuditEvent({ actor: auth.sub, role: auth.role, action: "dashboards.save", target: id, outcome: "executed" });
  return NextResponse.json({ dashboard: layout }, { status: 201 });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const id = req.nextUrl.searchParams.get("id") || "";
  const existing = await loadDashboards();
  const next = existing.filter((d) => d.id !== id);
  if (next.length === existing.length) return NextResponse.json({ error: "Dashboard not found" }, { status: 404 });
  await getStateStore().set(stateKey("cache", KEY), JSON.stringify(next), TTL);
  emitAuditEvent({ actor: auth.sub, role: auth.role, action: "dashboards.delete", target: id, outcome: "executed" });
  return NextResponse.json({ ok: true });
}
