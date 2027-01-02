/**
 * Alert routing matrix, quiet-hours evaluation, maintenance-window suppression,
 * failed-webhook DLQ tracking, and RFC-5322 email payload builder.
 */

export type RouteChannel = "slack" | "teams" | "pagerduty" | "jira" | "email";
export type AlertSeverity = "low" | "medium" | "high" | "critical";

export interface RoutingRule {
  id: string;
  name: string;
  minSeverity: AlertSeverity;
  categories?: string[];
  channels: RouteChannel[];
  quietHoursUtc?: { startHour: number; endHour: number };
  enabled: boolean;
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  hosts: string[];
  startsAt: string;
  endsAt: string;
  reason: string;
}

export interface FailedDelivery {
  id: string;
  channel: RouteChannel;
  alertId: string;
  error: string;
  attempts: number;
  failedAt: string;
}

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const DEFAULT_ROUTING_RULES: RoutingRule[] = [
  {
    id: "route-critical",
    name: "Critical incidents page on-call",
    minSeverity: "critical",
    channels: ["pagerduty", "slack"],
    enabled: true,
  },
  {
    id: "route-high-jira",
    name: "High/medium incidents open Jira ticket",
    minSeverity: "medium",
    channels: ["jira"],
    quietHoursUtc: { startHour: 22, endHour: 6 },
    enabled: true,
  },
];

export function isInQuietHours(utcHour: number, window?: { startHour: number; endHour: number }): boolean {
  if (!window) return false;
  const { startHour, endHour } = window;
  if (startHour === endHour) return false;
  return startHour < endHour
    ? utcHour >= startHour && utcHour < endHour
    : utcHour >= startHour || utcHour < endHour;
}

export function isSuppressedByMaintenance(
  hostname: string | undefined,
  windows: MaintenanceWindow[],
  nowIso: string = new Date().toISOString(),
): MaintenanceWindow | null {
  if (!hostname) return null;
  const nowMs = Date.parse(nowIso);
  for (const w of windows) {
    const startMs = Date.parse(w.startsAt);
    const endMs = Date.parse(w.endsAt);
    if (Number.isNaN(startMs) || Number.isNaN(endMs)) continue;
    if (nowMs >= startMs && nowMs <= endMs && (w.hosts.includes("*") || w.hosts.includes(hostname))) {
      return w;
    }
  }
  return null;
}

export function resolveChannels(
  alert: { severity: AlertSeverity; category?: string; hostname?: string },
  rules: RoutingRule[],
  windows: MaintenanceWindow[] = [],
  now: Date = new Date(),
): { suppressedBy: string | null; channels: RouteChannel[]; matchedRules: string[] } {
  const maint = isSuppressedByMaintenance(alert.hostname, windows, now.toISOString());
  if (maint) {
    return { suppressedBy: maint.id, channels: [], matchedRules: [] };
  }
  const channels = new Set<RouteChannel>();
  const matchedRules: string[] = [];
  const utcHour = now.getUTCHours();
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (SEVERITY_RANK[alert.severity] < SEVERITY_RANK[rule.minSeverity]) continue;
    if (rule.categories?.length && (!alert.category || !rule.categories.includes(alert.category))) continue;
    if (alert.severity !== "critical" && isInQuietHours(utcHour, rule.quietHoursUtc)) continue;
    matchedRules.push(rule.id);
    for (const ch of rule.channels) channels.add(ch);
  }
  return { suppressedBy: null, channels: Array.from(channels), matchedRules };
}

export function formatEmailMessage(input: {
  from: string;
  to: string[];
  subject: string;
  body: string;
}): string {
  const cleanHeader = (v: string) => v.replace(/[\r\n]+/g, " ").trim();
  return [
    `From: ${cleanHeader(input.from)}`,
    `To: ${input.to.map(cleanHeader).join(", ")}`,
    `Subject: ${cleanHeader(input.subject)}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    input.body,
  ].join("\r\n");
}
