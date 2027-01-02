import crypto from "crypto";
import { getStateStore, stateKey } from "./state-store";

export type CaseStatus = "new" | "triaging" | "contained" | "closed";
export type CaseSeverity = "low" | "medium" | "high" | "critical";

export interface CaseComment {
  id: string;
  author: string;
  body: string;
  createdAt: string;
}

export interface CaseRecord {
  id: string;
  title: string;
  severity: CaseSeverity;
  status: CaseStatus;
  assignee: string | null;
  tags: string[];
  linkedAlertIds: string[];
  slaDueAt: string;
  snoozedUntil: string | null;
  comments: CaseComment[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

const CASES_KEY = "cases_v1";
const CASES_TTL_SECONDS = 86_400 * 365;
const MAX_CASES = 500;
const SLA_HOURS: Record<CaseSeverity, number> = {
  critical: 1,
  high: 4,
  medium: 24,
  low: 72,
};

export function isValidCaseStatus(value: unknown): value is CaseStatus {
  return value === "new" || value === "triaging" || value === "contained" || value === "closed";
}

export function isValidCaseSeverity(value: unknown): value is CaseSeverity {
  return value === "low" || value === "medium" || value === "high" || value === "critical";
}

export function createCaseRecord(
  input: {
    title: string;
    severity: CaseSeverity;
    assignee?: string | null;
    tags?: string[];
    linkedAlertIds?: string[];
    createdBy: string;
  },
  nowMs: number = Date.now(),
): CaseRecord {
  const createdAt = new Date(nowMs).toISOString();
  const slaDueAt = new Date(nowMs + SLA_HOURS[input.severity] * 3_600_000).toISOString();
  return {
    id: `case-${crypto.randomBytes(6).toString("hex")}`,
    title: input.title.trim().slice(0, 200),
    severity: input.severity,
    status: "new",
    assignee: input.assignee ? input.assignee.trim().slice(0, 120) : null,
    tags: Array.from(new Set((input.tags ?? []).map((t) => String(t).trim()).filter(Boolean))).slice(0, 20),
    linkedAlertIds: Array.from(
      new Set((input.linkedAlertIds ?? []).map((id) => String(id).trim()).filter(Boolean)),
    ).slice(0, 100),
    slaDueAt,
    snoozedUntil: null,
    comments: [],
    createdBy: input.createdBy,
    createdAt,
    updatedAt: createdAt,
  };
}

export async function listCases(): Promise<CaseRecord[]> {
  try {
    const raw = await getStateStore().get(stateKey("cache", CASES_KEY));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as CaseRecord[]) : [];
  } catch {
    return [];
  }
}

export async function saveCases(cases: CaseRecord[]): Promise<void> {
  const trimmed = cases.slice(0, MAX_CASES);
  await getStateStore().set(stateKey("cache", CASES_KEY), JSON.stringify(trimmed), CASES_TTL_SECONDS);
}
