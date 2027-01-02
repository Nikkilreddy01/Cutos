import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface HandoffNote {
  id: string;
  shift: "day" | "swing" | "night";
  author: string;
  summary: string;
  open_items: string[];
  created_at: string;
}

interface WatchlistEntry {
  id: string;
  kind: "host" | "user" | "ip" | "domain";
  value: string;
  reason: string;
  risk: "medium" | "high" | "critical";
  added_by: string;
  added_at: string;
}

const NOTES_KEY = "shift_handoff_notes_v1";
const WATCH_KEY = "high_risk_watchlist_v1";
const TTL = 86_400 * 365;
const VALID_SHIFTS = new Set(["day", "swing", "night"]);
const VALID_KINDS = new Set(["host", "user", "ip", "domain"]);
const VALID_RISKS = new Set(["medium", "high", "critical"]);

async function readList<T>(key: string): Promise<T[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", key));
    return raw ? (JSON.parse(raw) as T[]) : [];
  } catch {
    return [];
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const [notes, watchlist] = await Promise.all([
    readList<HandoffNote>(NOTES_KEY),
    readList<WatchlistEntry>(WATCH_KEY),
  ]);
  return NextResponse.json({ notes, watchlist });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  if (body?.type === "note") {
    const summary = typeof body?.summary === "string" ? body.summary.trim().slice(0, 2000) : "";
    const shift = VALID_SHIFTS.has(body?.shift) ? body.shift : "day";
    if (!summary) {
      return NextResponse.json({ error: "summary is required" }, { status: 400 });
    }
    const openItems = Array.isArray(body?.open_items)
      ? body.open_items.map((x: unknown) => String(x).trim().slice(0, 200)).filter(Boolean).slice(0, 20)
      : [];
    const notes = await readList<HandoffNote>(NOTES_KEY);
    const note: HandoffNote = {
      id: `hn-${crypto.randomBytes(4).toString("hex")}`,
      shift,
      author: auth.sub,
      summary,
      open_items: openItems,
      created_at: new Date().toISOString(),
    };
    notes.unshift(note);
    await getStateStore().set(stateKey("cache", NOTES_KEY), JSON.stringify(notes.slice(0, 200)), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "handoff.note.create",
      target: note.id,
      outcome: "executed",
    });
    return NextResponse.json({ note }, { status: 201 });
  }

  if (body?.type === "watchlist") {
    const value = typeof body?.value === "string" ? body.value.trim().slice(0, 256) : "";
    const kind = VALID_KINDS.has(body?.kind) ? body.kind : "host";
    const risk = VALID_RISKS.has(body?.risk) ? body.risk : "high";
    const reason = typeof body?.reason === "string" ? body.reason.trim().slice(0, 300) : "";
    if (!value) {
      return NextResponse.json({ error: "value is required" }, { status: 400 });
    }
    const watchlist = await readList<WatchlistEntry>(WATCH_KEY);
    const entry: WatchlistEntry = {
      id: `wl-${crypto.randomBytes(4).toString("hex")}`,
      kind,
      value,
      reason,
      risk,
      added_by: auth.sub,
      added_at: new Date().toISOString(),
    };
    const next = [entry, ...watchlist.filter((w) => !(w.kind === kind && w.value === value))].slice(0, 500);
    await getStateStore().set(stateKey("cache", WATCH_KEY), JSON.stringify(next), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "watchlist.entry.upsert",
      target: `${kind}:${value}`,
      outcome: "executed",
    });
    return NextResponse.json({ entry }, { status: 201 });
  }

  return NextResponse.json({ error: "type must be 'note' or 'watchlist'" }, { status: 400 });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const id = req.nextUrl.searchParams.get("id") || "";
  if (!id) return NextResponse.json({ error: "id is required" }, { status: 400 });

  const watchlist = await readList<WatchlistEntry>(WATCH_KEY);
  const next = watchlist.filter((w) => w.id !== id);
  if (next.length === watchlist.length) {
    return NextResponse.json({ error: "Watchlist entry not found" }, { status: 404 });
  }
  await getStateStore().set(stateKey("cache", WATCH_KEY), JSON.stringify(next), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "watchlist.entry.delete",
    target: id,
    outcome: "executed",
  });
  return NextResponse.json({ ok: true });
}
