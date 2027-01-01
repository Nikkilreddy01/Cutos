import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { getSession, hasRole, requireRole } from "@/lib/auth";
import {
  BUILTIN_PLAYBOOKS,
  dispatchWebhookWithRetry,
  getPlaybookById,
  planPlaybookExecution,
  type PlaybookContext,
} from "@/lib/soar";

export const dynamic = "force-dynamic";

const SECUREBANK_URL = process.env.SECUREBANK_URL || "http://clif-securebank:5000";

/**
 * GET /api/soar/playbooks — List available SOAR response playbooks.
 */
export async function GET() {
  const access = await requireRole("auditor");
  if (access instanceof Response) return access;
  return NextResponse.json({ playbooks: BUILTIN_PLAYBOOKS });
}

/**
 * POST /api/soar/playbooks — Plan (dry_run) or execute a SOAR playbook.
 *
 * Body: { playbook_id, context?, dry_run?: boolean, approved?: boolean }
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
        action: "soar.playbook.execute",
        target: "unknown",
        outcome: "denied",
      });
      return NextResponse.json({ error: "Insufficient role (analyst required)" }, { status: 403 });
    }

    const body = await req.json();
    const playbookId = typeof body?.playbook_id === "string" ? body.playbook_id : "";
    const playbook = getPlaybookById(playbookId);
    if (!playbook) {
      return NextResponse.json({ error: "Unknown playbook_id" }, { status: 404 });
    }

    const dryRun = body?.dry_run !== false || process.env.CUTOS_SOAR_EXECUTE !== "true";
    const approved = body?.approved === true;
    const rawContext = (body?.context && typeof body.context === "object"
      ? body.context
      : {}) as PlaybookContext;

    const context: PlaybookContext = {
      investigation_id: rawContext.investigation_id || "",
      ip: rawContext.ip,
      username: rawContext.username,
      reason: rawContext.reason || `Executed playbook ${playbook.id}`,
      webhook_url: process.env.SOAR_WEBHOOK_URL,
    };

    const plan = planPlaybookExecution(playbook, context, { dryRun, approved });

    if (dryRun) {
      emitAuditEvent({
        actor: session.sub,
        role: session.role,
        action: "soar.playbook.dry_run",
        target: playbook.id,
        outcome: "dry_run",
        investigationId: context.investigation_id,
      });
      return NextResponse.json({
        playbook_id: playbook.id,
        mode: "dry_run",
        steps: plan,
      });
    }

    const results = [];
    for (const step of plan) {
      if (step.status !== "planned") {
        results.push(step);
        continue;
      }

      if (step.action === "notify_webhook" && context.webhook_url) {
        const res = await dispatchWebhookWithRetry(context.webhook_url, {
          playbook_id: playbook.id,
          investigation_id: context.investigation_id,
          ip: context.ip,
          username: context.username,
          reason: context.reason,
          timestamp: new Date().toISOString(),
        });
        results.push({
          ...step,
          status: res.ok ? "executed" : "failed",
          detail: res.ok ? `Webhook delivered (HTTP ${res.status})` : res.error || "Webhook failed",
        });
        continue;
      }

      const targetMap: Record<string, { endpoint: string; payload: Record<string, unknown> }> = {
        block_ip: {
          endpoint: "/api/block-ip",
          payload: {
            ip: context.ip,
            reason: context.reason,
            investigation_id: context.investigation_id,
            blocked_by: "cutos-soar",
          },
        },
        unblock_ip: {
          endpoint: "/api/unblock-ip",
          payload: { ip: context.ip, reason: context.reason },
        },
        block_user: {
          endpoint: "/api/block-user",
          payload: {
            username: context.username,
            reason: context.reason,
            investigation_id: context.investigation_id,
            blocked_by: "cutos-soar",
          },
        },
        unblock_user: {
          endpoint: "/api/unblock-user",
          payload: { username: context.username, reason: context.reason },
        },
      };

      const target = targetMap[step.action];
      if (!target) {
        results.push({ ...step, status: "skipped", detail: "Unsupported action handler" });
        continue;
      }

      const res = await dispatchWebhookWithRetry(
        `${SECUREBANK_URL}${target.endpoint}`,
        target.payload,
        { timeoutMs: 5000, maxAttempts: 1 },
      );
      results.push({
        ...step,
        status: res.ok ? "executed" : "failed",
        detail: res.ok ? `Action completed (HTTP ${res.status})` : res.error || "Action failed",
      });
    }

    return NextResponse.json({
      playbook_id: playbook.id,
      mode: "execute",
      steps: results,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json(
      { error: "Failed to run SOAR playbook", detail: message },
      { status: 400 },
    );
  }
}
