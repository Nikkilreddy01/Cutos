import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface StoredApiKey {
  id: string;
  name: string;
  prefix: string;
  hash: string;
  role: "read_only" | "auditor" | "analyst" | "admin";
  expiresAt: string;
  createdBy: string;
  createdAt: string;
  revokedAt?: string;
}

const KEYS_STORE = "api_keys_v1";
const TTL = 86_400 * 365;
const VALID_ROLES = new Set(["read_only", "auditor", "analyst", "admin"]);

async function readKeys(): Promise<StoredApiKey[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", KEYS_STORE));
    return raw ? (JSON.parse(raw) as StoredApiKey[]) : [];
  } catch {
    return [];
  }
}

export async function GET() {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const keys = await readKeys();
  return NextResponse.json({
    keys: keys.map(({ hash: _hash, ...safe }) => safe),
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const name = typeof body?.name === "string" ? body.name.trim().slice(0, 80) : "";
  const role = VALID_ROLES.has(body?.role) ? body.role : "auditor";
  const expiresDays = Math.min(Math.max(1, Number(body?.expires_days ?? 30)), 365);
  if (!name) return NextResponse.json({ error: "Key name required" }, { status: 400 });

  const secret = `cutos_${crypto.randomBytes(24).toString("base64url")}`;
  const record: StoredApiKey = {
    id: `key-${crypto.randomBytes(4).toString("hex")}`,
    name,
    prefix: secret.slice(0, 12),
    hash: crypto.createHash("sha256").update(secret).digest("hex"),
    role,
    expiresAt: new Date(Date.now() + expiresDays * 86_400_000).toISOString(),
    createdBy: auth.sub,
    createdAt: new Date().toISOString(),
  };

  const keys = await readKeys();
  keys.unshift(record);
  await getStateStore().set(stateKey("cache", KEYS_STORE), JSON.stringify(keys.slice(0, 100)), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "admin.api_key.create",
    target: record.id,
    outcome: "executed",
    metadata: { role, expiresDays },
  });

  const { hash: _hash, ...safe } = record;
  // Plaintext token is returned only once on creation.
  return NextResponse.json({ key: safe, token: secret }, { status: 201 });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const id = req.nextUrl.searchParams.get("id") || "";
  if (!id) return NextResponse.json({ error: "id required" }, { status: 400 });

  const keys = await readKeys();
  const target = keys.find((k) => k.id === id);
  if (!target) return NextResponse.json({ error: "API key not found" }, { status: 404 });
  target.revokedAt = new Date().toISOString();
  await getStateStore().set(stateKey("cache", KEYS_STORE), JSON.stringify(keys), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "admin.api_key.revoke",
    target: id,
    outcome: "executed",
  });
  return NextResponse.json({ ok: true, id });
}
