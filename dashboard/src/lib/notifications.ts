/**
 * Outbound SOC notification adapters for Slack, Microsoft Teams, PagerDuty, and Jira.
 * Pure builders are dependency-free and unit-testable in dry-run mode.
 */

export type NotificationChannel = "slack" | "teams" | "pagerduty" | "jira";

export interface SecurityAlertPayload {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  summary: string;
  sourceIp?: string;
  hostname?: string;
  technique?: string;
  dashboardUrl?: string;
}

const PAGERDUTY_SEVERITY: Record<SecurityAlertPayload["severity"], string> = {
  low: "info",
  medium: "warning",
  high: "error",
  critical: "critical",
};

const JIRA_PRIORITY: Record<SecurityAlertPayload["severity"], string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Highest",
};

export function buildChannelPayload(
  channel: NotificationChannel,
  alert: SecurityAlertPayload,
  options: { jiraProjectKey?: string; pagerdutyRoutingKey?: string } = {},
): Record<string, unknown> {
  const metaParts = [
    alert.hostname ? `Host: ${alert.hostname}` : "",
    alert.sourceIp ? `IP: ${alert.sourceIp}` : "",
    alert.technique ? `MITRE: ${alert.technique}` : "",
  ].filter(Boolean);
  const metaLine = metaParts.join(" | ");

  if (channel === "slack") {
    return {
      text: `[${alert.severity.toUpperCase()}] ${alert.title}`,
      blocks: [
        {
          type: "header",
          text: { type: "plain_text", text: `[${alert.severity.toUpperCase()}] ${alert.title}` },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `${alert.summary}${metaLine ? `\n*Context:* ${metaLine}` : ""}`,
          },
        },
      ],
    };
  }

  if (channel === "teams") {
    return {
      "@type": "MessageCard",
      "@context": "http://schema.org/extensions",
      summary: alert.title,
      themeColor: alert.severity === "critical" ? "D13438" : "0078D4",
      title: `[${alert.severity.toUpperCase()}] ${alert.title}`,
      sections: [
        {
          text: alert.summary,
          facts: metaParts.map((part) => {
            const [name, ...rest] = part.split(": ");
            return { name, value: rest.join(": ") };
          }),
        },
      ],
    };
  }

  if (channel === "pagerduty") {
    return {
      routing_key: options.pagerdutyRoutingKey || "REPLACE_WITH_ROUTING_KEY",
      event_action: "trigger",
      dedup_key: `cutos-${alert.id}`,
      payload: {
        summary: `[${alert.severity.toUpperCase()}] ${alert.title}`,
        source: alert.hostname || "cutos-siem",
        severity: PAGERDUTY_SEVERITY[alert.severity],
        custom_details: {
          id: alert.id,
          summary: alert.summary,
          source_ip: alert.sourceIp,
          technique: alert.technique,
          dashboard_url: alert.dashboardUrl,
        },
      },
    };
  }

  return {
    fields: {
      project: { key: options.jiraProjectKey || "SEC" },
      summary: `[${alert.severity.toUpperCase()}] ${alert.title}`,
      description: `${alert.summary}${metaLine ? `\n\n${metaLine}` : ""}`,
      issuetype: { name: "Task" },
      priority: { name: JIRA_PRIORITY[alert.severity] },
      labels: ["cutos", alert.severity],
    },
  };
}

export function isValidHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}
