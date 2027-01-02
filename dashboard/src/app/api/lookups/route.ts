import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

export interface LookupList {
  name: string;
  kind: "ip" | "user" | "domain" | "hash" | "asset_label";
  entries: Record<string, string>;
  updatedBy: string;
  updatedAt: string;
}

const STORE_KEY = "cdb_lookup_lists_v1";
const TTL = 86_400 * 365;
const NAME_RE = /^[a-z0-9][a-z0-9_-]{1,47}$/;
const VALID_KINDS = new Set(["ip", "user", "domain", "hash", "asset_label"]);

async function readLists(): Promise<Record<string, LookupList>> {
  try {
    const raw = await getStateStore().get(stateKey("cache", STORE_KEY));
    return raw ? (JSON.parse(raw) as Record<string, LookupList>) : {};
  } catch {
    return {};
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const lists = await readLists();
  return NextResponse.json({ lists: Object.values(lists) });
}

export async function PUT(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const name = typeof body?.name === "string" ? body.name.trim().toLowerCase() : "";
  if (!NAME_RE.test(name)) {
    return NextResponse.json({ error: "Invalid list name (lowercase alphanumeric, -, _)" }, { status: 400 });
  }
  const kind = VALID_KINDS.has(body?.kind) ? body.kind : "ip";
  const rawEntries = body?.entries && typeof body.entries === "object" ? body.entries : {};
  const entries: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawEntries).slice(0, 1000)) {
    const ck = String(k).trim();
    if (ck) entries[ck] = String(v ?? "").slice(0, 200);
  }
  const lists = await readLists();
  const item: LookupList = {
    name,
    kind,
    entries,
    updatedBy: auth.sub,
    updatedAt: new Date().toISOString(),
  };
  lists[name] = item;
  await getStateStore().set(stateKey("cache", STORE_KEY), JSON.stringify(lists), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "lookups.upsert",
    target: name,
    outcome: "executed",
    metadata: { kind, count: Object.keys(entries).length },
  });
  return NextResponse.json({ list: item });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const name = (req.nextUrl.searchParams.get("name") || "").trim().toLowerCase();
  if (!name) return NextResponse.json({ error: "name required" }, { status: 400 });
  const lists = await readLists();
  delete lists[name];
  await getStateStore().set(stateKey("cache", STORE_KEY), JSON.stringify(lists), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "lookups.delete",
    target: name,
    outcome: "executed",
  });
  return NextResponse.json({ ok: true, name });
}
