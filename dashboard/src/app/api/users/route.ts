import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

type UserRole = "read_only" | "auditor" | "analyst" | "admin";

interface StoredUser {
  id: string;
  username: string;
  role: UserRole;
  tenant: string;
  enabled: boolean;
  passwordHash: string;
  created_at: string;
}

const USERS_KEY = "managed_users_v1";
const VALID_ROLES = new Set<UserRole>(["read_only", "auditor", "analyst", "admin"]);
const TTL = 86_400 * 365;

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

function publicUser(u: StoredUser) {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    tenant: u.tenant,
    enabled: u.enabled,
    created_at: u.created_at,
  };
}

async function loadUsers(): Promise<StoredUser[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", USERS_KEY));
    return raw ? (JSON.parse(raw) as StoredUser[]) : [];
  } catch {
    return [];
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;
  const users = await loadUsers();
  return NextResponse.json({ users: users.map(publicUser) });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const username = typeof body?.username === "string" ? body.username.trim().toLowerCase() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  const role: UserRole = VALID_ROLES.has(body?.role) ? body.role : "read_only";
  const tenant = typeof body?.tenant === "string" && body.tenant.trim() ? body.tenant.trim().slice(0, 64) : "default";

  if (!/^[a-z0-9._@-]{3,64}$/.test(username)) {
    return NextResponse.json({ error: "Invalid username (3-64 safe chars)" }, { status: 400 });
  }
  if (password.length < 12) {
    return NextResponse.json({ error: "Password must be at least 12 characters" }, { status: 400 });
  }
  const users = await loadUsers();
  if (users.some((u) => u.username === username)) {
    return NextResponse.json({ error: "Username already exists" }, { status: 409 });
  }
  const created: StoredUser = {
    id: `usr-${crypto.randomBytes(4).toString("hex")}`,
    username,
    role,
    tenant,
    enabled: true,
    passwordHash: hashPassword(password),
    created_at: new Date().toISOString(),
  };
  users.push(created);
  await getStateStore().set(stateKey("cache", USERS_KEY), JSON.stringify(users.slice(0, 500)), TTL);
  emitAuditEvent({ actor: auth.sub, role: auth.role, action: "users.create", target: username, outcome: "executed", metadata: { role } });
  return NextResponse.json({ user: publicUser(created) }, { status: 201 });
}

export async function PATCH(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();
  const id = typeof body?.id === "string" ? body.id.trim() : "";
  const users = await loadUsers();
  const target = users.find((u) => u.id === id);
  if (!target) return NextResponse.json({ error: "User not found" }, { status: 404 });
  if (VALID_ROLES.has(body?.role)) target.role = body.role;
  if (typeof body?.enabled === "boolean") target.enabled = body.enabled;
  await getStateStore().set(stateKey("cache", USERS_KEY), JSON.stringify(users), TTL);
  emitAuditEvent({ actor: auth.sub, role: auth.role, action: "users.update", target: target.username, outcome: "executed" });
  return NextResponse.json({ user: publicUser(target) });
}

export async function DELETE(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const id = req.nextUrl.searchParams.get("id") || "";
  const users = await loadUsers();
  const next = users.filter((u) => u.id !== id);
  if (next.length === users.length) return NextResponse.json({ error: "User not found" }, { status: 404 });
  await getStateStore().set(stateKey("cache", USERS_KEY), JSON.stringify(next), TTL);
  emitAuditEvent({ actor: auth.sub, role: auth.role, action: "users.delete", target: id, outcome: "executed" });
  return NextResponse.json({ ok: true });
}
