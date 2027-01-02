export type PlaybookActionType =
  | "block_ip"
  | "unblock_ip"
  | "block_user"
  | "unblock_user"
  | "notify_webhook";

export interface PlaybookStep {
  id: string;
  action: PlaybookActionType;
  requiresApproval: boolean;
  description: string;
}

export interface PlaybookDefinition {
  id: string;
  name: string;
  description: string;
  severityThreshold: "low" | "medium" | "high" | "critical";
  steps: PlaybookStep[];
}

export interface PlaybookContext {
  investigation_id?: string;
  ip?: string;
  username?: string;
  reason?: string;
  webhook_url?: string;
}

export interface PlannedStep {
  stepId: string;
  action: PlaybookActionType;
  status: "planned" | "skipped" | "blocked_awaiting_approval" | "executed" | "failed";
  detail: string;
  rollbackAction?: PlaybookActionType;
}

export const BUILTIN_PLAYBOOKS: PlaybookDefinition[] = [
  {
    id: "contain-malicious-ip",
    name: "Contain Malicious IP",
    description: "Block a confirmed attacker IP and dispatch an alert webhook.",
    severityThreshold: "high",
    steps: [
      {
        id: "step-block-ip",
        action: "block_ip",
        requiresApproval: true,
        description: "Block source IP at edge/application gateway",
      },
      {
        id: "step-notify",
        action: "notify_webhook",
        requiresApproval: false,
        description: "Send containment notification to SOAR webhook",
      },
    ],
  },
  {
    id: "contain-compromised-user",
    name: "Contain Compromised Account",
    description: "Disable/block a compromised user account and notify SOC responders.",
    severityThreshold: "high",
    steps: [
      {
        id: "step-block-user",
        action: "block_user",
        requiresApproval: true,
        description: "Lock compromised user account",
      },
      {
        id: "step-notify",
        action: "notify_webhook",
        requiresApproval: false,
        description: "Send account containment notification to SOAR webhook",
      },
    ],
  },
  {
    id: "rollback-containment",
    name: "Rollback Containment",
    description: "Unblock previously contained IP and/or user account.",
    severityThreshold: "medium",
    steps: [
      {
        id: "step-unblock-ip",
        action: "unblock_ip",
        requiresApproval: true,
        description: "Remove IP block",
      },
      {
        id: "step-unblock-user",
        action: "unblock_user",
        requiresApproval: true,
        description: "Restore blocked user account",
      },
    ],
  },
];

const ROLLBACK_MAP: Partial<Record<PlaybookActionType, PlaybookActionType>> = {
  block_ip: "unblock_ip",
  block_user: "unblock_user",
};

export function getPlaybookById(id: string): PlaybookDefinition | undefined {
  return BUILTIN_PLAYBOOKS.find((p) => p.id === id);
}

export function planPlaybookExecution(
  playbook: PlaybookDefinition,
  context: PlaybookContext,
  options: { dryRun: boolean; approved: boolean },
): PlannedStep[] {
  return playbook.steps.map((step) => {
    if (
      (step.action === "block_ip" || step.action === "unblock_ip") &&
      !context.ip
    ) {
      return {
        stepId: step.id,
        action: step.action,
        status: "skipped",
        detail: "No ip provided in context",
      };
    }

    if (
      (step.action === "block_user" || step.action === "unblock_user") &&
      !context.username
    ) {
      return {
        stepId: step.id,
        action: step.action,
        status: "skipped",
        detail: "No username provided in context",
      };
    }

    if (step.action === "notify_webhook" && !context.webhook_url) {
      return {
        stepId: step.id,
        action: step.action,
        status: "skipped",
        detail: "No webhook_url configured",
      };
    }

    if (step.requiresApproval && !options.approved && !options.dryRun) {
      return {
        stepId: step.id,
        action: step.action,
        status: "blocked_awaiting_approval",
        detail: "Action requires explicit analyst approval (approved: true)",
        rollbackAction: ROLLBACK_MAP[step.action],
      };
    }

    return {
      stepId: step.id,
      action: step.action,
      status: "planned",
      detail: step.description,
      rollbackAction: ROLLBACK_MAP[step.action],
    };
  });
}

export async function dispatchWebhookWithRetry(
  webhookUrl: string,
  payload: Record<string, unknown>,
  options: { timeoutMs?: number; maxAttempts?: number } = {},
): Promise<{ ok: boolean; status?: number; error?: string }> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const maxAttempts = Math.max(1, options.maxAttempts ?? 2);

  let parsed: URL;
  try {
    parsed = new URL(webhookUrl);
  } catch {
    return { ok: false, error: "Invalid webhook URL" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: "Webhook URL must use http or https" };
  }

  let lastError = "Unknown error";
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(parsed.toString(), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
        redirect: "error",
      });
      if (resp.ok) {
        return { ok: true, status: resp.status };
      }
      lastError = `Webhook returned HTTP ${resp.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : "Request failed";
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, error: lastError };
}
