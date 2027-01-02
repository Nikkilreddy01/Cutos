import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface SavedSearch {
  id: string;
  name: string;
  query: string;
  category?: string;
  createdBy: string;
  createdAt: string;
}

const STORE_KEY = "saved_searches_v1";
const TTL = 86_400 * 365;

async function readSaved(): Promise<SavedSearch[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", STORE_KEY));
    return raw ? (JSON.parse(raw) as SavedSearch[]) : [];
  } catch {
    return [];
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  return NextResponse.json({ searches: await readSaved() });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const name = typeof body?.name === "string" ? body.name.trim().slice(0, 80) : "";
  const query = typeof body?.query === "string" ? body.query.trim().slice(0, 1000) : "";
  if (!name || !query) {
    return NextResponse.json({ error: "name and query are required" }, { status: 400 });
  }
  const items = await readSaved();
  const record: SavedSearch = {
    id: `srch-${crypto.randomBytes(4).toString("hex")}`,
    name,
    query,
    category: typeof body?.category === "string" ? body.category.slice(0, 40) : undefined,
    createdBy: auth.sub,
    createdAt: new Date().toISOString(),
  };
  items.unshift(record);
  await getStateStore().set(stateKey("cache", STORE_KEY), JSON.stringify(items.slice(0, 100)), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "search.saved.create",
    target: record.id,
    outcome: "executed",
  });
  return NextResponse.json({ search: record }, { status: 201 });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const id = req.nextUrl.searchParams.get("id") || "";
  if (!id) return NextResponse.json({ error: "id required" }, { status: 400 });
  const items = await readSaved();
  const next = items.filter((i) => i.id !== id);
  await getStateStore().set(stateKey("cache", STORE_KEY), JSON.stringify(next), TTL);
  return NextResponse.json({ ok: true, id });
}
