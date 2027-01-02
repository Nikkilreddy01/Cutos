import { responseAdapter } from "@/lib/response-adapter";
import { approvalGate } from "@/lib/response-approval";
import { containmentRisk } from "@/lib/soar";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { getSession, hasRole, requireRole } from "@/lib/auth";

export const dynamic = "force-dynamic";


/**
 * POST /api/block-user — Block a user on SecureBank (SOAR response action)
 *
 * Body: { username, reason?, investigation_id?, action: "block" | "unblock" }
 */
export async function POST(req: NextRequest) {
  try {
    const session = await getSession();
    if (!session) {
      return NextResponse.json({ error: "Authentication required" }, { status: 401 });
    }
    if (!hasRole(session, "analyst")) {
      emitAuditEvent({
        actor: session.sub,
        role: session.role,
        action: "response.user.block",
        target: "unauthorized",
        outcome: "denied",
      });
      return NextResponse.json({ error: "Insufficient role (analyst required)" }, { status: 403 });
    }

    const body = await req.json();
    const { username, reason, investigation_id, action } = body;

    if (!username) {
      return NextResponse.json({ error: "username required" }, { status: 400 });
    }

    const operation = action === "unblock" ? "unblock_user" : "block_user";
    const dryRun = body.dry_run !== false || process.env.CUTOS_SOAR_EXECUTE !== "true";
    const risk = containmentRisk(operation, username) ??
      await approvalGate(session, operation, username, investigation_id, reason, dryRun || body.approved !== true);
    if (risk || dryRun || body.approved !== true) {
      const denied = !!risk || !dryRun;
      emitAuditEvent({ actor: session.sub, role: session.role, action: "response.user.preflight",
        target: String(username).slice(0, 128), outcome: denied ? "denied" : "dry_run" });
      return NextResponse.json({ executed: false, dry_run: dryRun,
        reason: risk ?? (dryRun ? "Dry run" : "Approval required") }, { status: denied ? 403 : 200 });
    }

    const resp = await responseAdapter.request(operation, {
      username, reason: reason || "SIEM investigation", investigation_id: investigation_id || "",
      blocked_by: session.sub,
    });

    const data = await resp.json();
    emitAuditEvent({
      actor: session.sub,
      role: session.role,
      action: action === "unblock" ? "response.user.unblock" : "response.user.block",
      target: String(username),
      outcome: resp.ok ? "executed" : "failed",
      investigationId: investigation_id ? String(investigation_id) : undefined,
    });
    return NextResponse.json(data, { status: resp.ok ? 200 : 502 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json(
      { error: "Failed to reach SecureBank", detail: message },
      { status: 502 },
    );
  }
}

/**
 * GET /api/block-user — List blocked users
 */
export async function GET() {
  const access = await requireRole("auditor");
  if (access instanceof Response) return access;
  try {
    const resp = await responseAdapter.request("list_user");
    const data = await resp.json();
    return NextResponse.json(data, { status: resp.ok ? 200 : 502 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json(
      { error: "Failed to reach SecureBank", detail: message },
      { status: 502 },
    );
  }
}
