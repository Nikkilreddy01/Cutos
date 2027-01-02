import { respond } from "@/lib/containment";
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth";
import {
  BUILTIN_PLAYBOOKS,
  dispatchWebhookWithRetry,
  getPlaybookById,
  planPlaybookExecution,
  type PlaybookContext,
} from "@/lib/soar";

export const dynamic = "force-dynamic";

/**
 * GET /api/soar/playbooks — List available SOAR response playbooks.
 */
export async function GET() {
  const access = await requireRole("auditor");
  if (access instanceof Response) return access;
  return NextResponse.json({ playbooks: BUILTIN_PLAYBOOKS });
}

export async function POST(req: NextRequest) {
  const session = await requireRole("analyst");
  if (session instanceof Response) return session;
  const body = await req.json().catch(() => null);
  const playbook = getPlaybookById(body?.playbook_id);
  if (!playbook)
    return NextResponse.json({ error: "Unknown playbook" }, { status: 404 });
  const raw = body.context || {};
  const context: PlaybookContext = {
    ip: raw.ip,
    username: raw.username,
    reason: raw.reason,
    investigation_id: raw.investigation_id,
    webhook_url: process.env.SOAR_WEBHOOK_URL,
  };
  const rollback = playbook.id === "rollback-containment";
  if (rollback && Boolean(raw.ip) === Boolean(raw.username)) {
    return NextResponse.json(
      { error: "Specify one rollback target per approval" },
      { status: 400 },
    );
  }
  const kind =
    playbook.id === "contain-malicious-ip" || (rollback && raw.ip)
      ? "ip"
      : "user";
  if (kind === "ip") delete context.username;
  else delete context.ip;
  try {
    const result = await respond(
      kind,
      {
        ...context,
        action: rollback ? "unblock" : "block",
        dry_run: body.dry_run,
        approval_id: body.approval_id,
        decision: body.decision,
        lease_seconds: body.lease_seconds,
      },
      session,
      playbook.id,
    );
    const executed = result.mode === "execute";
    const steps = planPlaybookExecution(playbook, context, {
      dryRun: result.mode === "dry_run",
      approved: executed,
    });
    for (const step of steps) {
      if (!executed || step.status !== "planned") continue;
      if (step.action === "notify_webhook" && context.webhook_url) {
        const delivery = await dispatchWebhookWithRetry(context.webhook_url, {
          playbook_id: playbook.id,
          ip: context.ip,
          username: context.username,
          investigation_id: context.investigation_id,
          expires_at: result.expires_at,
        });
        step.status = delivery.ok ? "executed" : "failed";
      } else step.status = "executed";
    }
    return NextResponse.json(
      { ...result, playbook_id: playbook.id, steps },
      {
        status:
          result.mode === "invalid"
            ? 400
            : result.mode === "denied"
              ? 403
              : result.mode === "failed"
                ? 502
                : 200,
      },
    );
  } catch {
    return NextResponse.json(
      { error: "Approval store unavailable" },
      { status: 503 },
    );
  }
}
