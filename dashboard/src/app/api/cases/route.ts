import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import {
  createCaseRecord,
  isValidCaseSeverity,
  isValidCaseStatus,
  listCases,
  saveCases,
} from "@/lib/cases";

export const dynamic = "force-dynamic";

/**
 * GET /api/cases — List collaborative SOC cases with optional status/severity filters.
 */
export async function GET(req: NextRequest) {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;

  const status = req.nextUrl.searchParams.get("status") || "all";
  const severity = req.nextUrl.searchParams.get("severity") || "all";
  const cases = await listCases();
  const filtered = cases.filter((c) => {
    if (status !== "all" && c.status !== status) return false;
    if (severity !== "all" && c.severity !== severity) return false;
    return true;
  });

  return NextResponse.json({ total: cases.length, filtered: filtered.length, cases: filtered });
}

/**
 * POST /api/cases — Create a new case record.
 */
export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;

  try {
    const body = await req.json();
    const title = typeof body?.title === "string" ? body.title.trim() : "";
    const severity = isValidCaseSeverity(body?.severity) ? body.severity : "medium";
    if (!title) {
      return NextResponse.json({ error: "Case title is required" }, { status: 400 });
    }
    const record = createCaseRecord({
      title,
      severity,
      assignee: typeof body?.assignee === "string" ? body.assignee : null,
      tags: Array.isArray(body?.tags) ? body.tags : [],
      linkedAlertIds: Array.isArray(body?.linked_alert_ids) ? body.linked_alert_ids : [],
      createdBy: auth.sub,
    });
    const cases = await listCases();
    cases.unshift(record);
    await saveCases(cases);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "cases.create",
      target: record.id,
      outcome: "executed",
      metadata: { severity: record.severity },
    });
    return NextResponse.json({ case: record }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: "Failed to create case", detail: err instanceof Error ? err.message : "Invalid JSON" },
      { status: 400 },
    );
  }
}

/**
 * PATCH /api/cases — Update status, assignee, snooze, linked alerts, or add a comment.
 */
export async function PATCH(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;

  try {
    const body = await req.json();
    const id = typeof body?.id === "string" ? body.id.trim() : "";
    if (!id) return NextResponse.json({ error: "Case id is required" }, { status: 400 });

    const cases = await listCases();
    const target = cases.find((c) => c.id === id);
    if (!target) return NextResponse.json({ error: "Case not found" }, { status: 404 });

    if (isValidCaseStatus(body?.status)) target.status = body.status;
    if (isValidCaseSeverity(body?.severity)) target.severity = body.severity;
    if (body?.assignee === null || typeof body?.assignee === "string") {
      target.assignee = body.assignee ? body.assignee.trim().slice(0, 120) : null;
    }
    if (body?.snoozed_until === null || typeof body?.snoozed_until === "string") {
      target.snoozedUntil = body.snoozed_until || null;
    }
    if (Array.isArray(body?.merge_alert_ids)) {
      target.linkedAlertIds = Array.from(
        new Set([...target.linkedAlertIds, ...body.merge_alert_ids.map((x: unknown) => String(x).trim()).filter(Boolean)]),
      ).slice(0, 100);
    }
    if (typeof body?.merge_from_case_id === "string" && body.merge_from_case_id.trim()) {
      const sourceId = body.merge_from_case_id.trim();
      if (sourceId === target.id) {
        return NextResponse.json({ error: "Cannot merge a case into itself" }, { status: 400 });
      }
      const source = cases.find((c) => c.id === sourceId);
      if (!source) {
        return NextResponse.json({ error: "Source case not found" }, { status: 404 });
      }
      target.linkedAlertIds = Array.from(new Set([...target.linkedAlertIds, ...source.linkedAlertIds])).slice(0, 100);
      target.comments.push({
        id: `cmt-${crypto.randomBytes(4).toString("hex")}`,
        author: auth.sub,
        body: `Merged duplicate case ${source.id} (${source.title})`,
        createdAt: new Date().toISOString(),
      });
      source.status = "closed";
      source.updatedAt = new Date().toISOString();
      source.comments.push({
        id: `cmt-${crypto.randomBytes(4).toString("hex")}`,
        author: auth.sub,
        body: `Closed and merged into ${target.id}`,
        createdAt: new Date().toISOString(),
      });
    }
    if (typeof body?.comment === "string" && body.comment.trim()) {
      target.comments.push({
        id: `cmt-${crypto.randomBytes(4).toString("hex")}`,
        author: auth.sub,
        body: body.comment.trim().slice(0, 2000),
        createdAt: new Date().toISOString(),
      });
    }
    target.updatedAt = new Date().toISOString();
    await saveCases(cases);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "cases.update",
      target: target.id,
      outcome: "executed",
      metadata: { status: target.status, assignee: target.assignee },
    });
    return NextResponse.json({ case: target });
  } catch (err) {
    return NextResponse.json(
      { error: "Failed to update case", detail: err instanceof Error ? err.message : "Invalid JSON" },
      { status: 400 },
    );
  }
}
