import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { getSession, hasRole } from "@/lib/auth";
import {
  buildChannelPayload,
  isValidHttpUrl,
  type NotificationChannel,
  type SecurityAlertPayload,
} from "@/lib/notifications";

export const dynamic = "force-dynamic";

const CHANNELS: NotificationChannel[] = ["slack", "teams", "pagerduty", "jira"];

/**
 * POST /api/integrations/notify — Format (dry_run) or deliver a SOC alert notification.
 */
export async function POST(req: NextRequest) {
  const session = await getSession();
  if (!session) {
    return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  }
  if (!hasRole(session, "analyst")) {
    return NextResponse.json({ error: "Insufficient role (analyst required)" }, { status: 403 });
  }

  try {
    const body = await req.json();
    const channel = body?.channel as NotificationChannel;
    if (!CHANNELS.includes(channel)) {
      return NextResponse.json({ error: "Unsupported channel" }, { status: 400 });
    }

    const alert = body?.alert as SecurityAlertPayload | undefined;
    if (!alert?.id || !alert?.title || !alert?.severity || !alert?.summary) {
      return NextResponse.json(
        { error: "alert.{id,title,severity,summary} required" },
        { status: 400 },
      );
    }

    const dryRun = body?.dry_run !== false;
    const payload = buildChannelPayload(channel, alert, {
      jiraProjectKey: process.env.JIRA_PROJECT_KEY,
      pagerdutyRoutingKey: process.env.PAGERDUTY_ROUTING_KEY,
    });

    if (dryRun) {
      emitAuditEvent({
        actor: session.sub,
        role: session.role,
        action: `integrations.notify.${channel}`,
        target: alert.id,
        outcome: "dry_run",
      });
      return NextResponse.json({ channel, mode: "dry_run", payload });
    }

    const envUrlMap: Record<NotificationChannel, string | undefined> = {
      slack: process.env.SLACK_WEBHOOK_URL,
      teams: process.env.TEAMS_WEBHOOK_URL,
      pagerduty: "https://events.pagerduty.com/v2/enqueue",
      jira: process.env.JIRA_ISSUES_URL,
    };
    const targetUrl = typeof body?.webhook_url === "string" ? body.webhook_url : envUrlMap[channel];
    if (!targetUrl || !isValidHttpUrl(targetUrl)) {
      return NextResponse.json(
        { error: `Missing or invalid target URL for ${channel}` },
        { status: 400 },
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(targetUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      emitAuditEvent({
        actor: session.sub,
        role: session.role,
        action: `integrations.notify.${channel}`,
        target: alert.id,
        outcome: resp.ok ? "executed" : "failed",
      });
      return NextResponse.json(
        { channel, mode: "send", ok: resp.ok, status: resp.status },
        { status: resp.ok ? 200 : 502 },
      );
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json({ error: "Notification failed", detail: message }, { status: 400 });
  }
}
