"use client";

import { useEffect, useState, useCallback } from "react";
import { Briefcase, Plus } from "lucide-react";

interface CaseComment {
  id: string;
  author: string;
  body: string;
  createdAt: string;
}

interface CaseItem {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  status: "new" | "triaging" | "contained" | "closed";
  assignee: string | null;
  linkedAlertIds: string[];
  slaDueAt: string;
  comments: CaseComment[];
  updatedAt: string;
}

export default function CasesPage() {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("all");
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<"low" | "medium" | "high" | "critical">("high");
  const [assignee, setAssignee] = useState("");
  const [commentMap, setCommentMap] = useState<Record<string, string>>({});
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    const qs = statusFilter === "all" ? "" : `?status=${encodeURIComponent(statusFilter)}`;
    const resp = await fetch(`/api/cases${qs}`, { cache: "no-store" });
    if (!resp.ok) {
      setError(`Failed to load cases (HTTP ${resp.status})`);
      return;
    }
    const data = await resp.json();
    setCases(data.cases || []);
  }, [statusFilter]);

  useEffect(() => {
    load();
  }, [load]);

  const createCase = async () => {
    if (!title.trim()) return;
    const resp = await fetch("/api/cases", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title, severity, assignee: assignee || null }),
    });
    if (!resp.ok) {
      setError(`Create failed (HTTP ${resp.status})`);
      return;
    }
    setTitle("");
    setAssignee("");
    await load();
  };

  const updateCase = async (id: string, patch: Record<string, unknown>) => {
    const resp = await fetch("/api/cases", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, ...patch }),
    });
    if (!resp.ok) {
      setError(`Update failed (HTTP ${resp.status})`);
      return;
    }
    await load();
  };

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="flex items-center gap-2 text-xl font-semibold">
          <Briefcase className="h-5 w-5 text-primary" /> Cases & Shift Triage
        </h1>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-sm"
        >
          <option value="all">All statuses</option>
          <option value="new">New</option>
          <option value="triaging">Triaging</option>
          <option value="contained">Contained</option>
          <option value="closed">Closed</option>
        </select>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </div>
      )}

      <div className="flex flex-wrap gap-2 rounded-lg border border-border p-3">
        <input
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="New case title..."
          className="flex-1 min-w-[200px] rounded-md border border-border bg-background px-3 py-1.5 text-sm"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value as CaseItem["severity"])}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-sm"
        >
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <input
          value={assignee}
          onChange={(e) => setAssignee(e.target.value)}
          placeholder="Assignee (optional)"
          className="rounded-md border border-border bg-background px-3 py-1.5 text-sm"
        />
        <button
          onClick={createCase}
          className="flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground"
        >
          <Plus className="h-4 w-4" /> Create
        </button>
      </div>

      <div className="space-y-3">
        {cases.length === 0 ? (
          <div className="text-sm text-muted-foreground">No cases found.</div>
        ) : (
          cases.map((c) => (
            <div key={c.id} className="space-y-3 rounded-lg border border-border p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-medium">
                    {c.title} <span className="text-xs uppercase text-muted-foreground">({c.severity})</span>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {c.id} · assignee: {c.assignee || "unassigned"} · SLA: {new Date(c.slaDueAt).toLocaleString()} ·{" "}
                    linked alerts: {c.linkedAlertIds.length}
                  </div>
                </div>
                <select
                  value={c.status}
                  onChange={(e) => updateCase(c.id, { status: e.target.value })}
                  className="rounded border border-border bg-background px-2 py-1 text-xs"
                >
                  <option value="new">new</option>
                  <option value="triaging">triaging</option>
                  <option value="contained">contained</option>
                  <option value="closed">closed</option>
                </select>
              </div>
              {c.comments.length > 0 && (
                <ul className="space-y-1 border-l-2 border-border pl-3 text-xs text-muted-foreground">
                  {c.comments.map((cm) => (
                    <li key={cm.id}>
                      <strong className="text-foreground">{cm.author}:</strong> {cm.body}
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex gap-2">
                <input
                  value={commentMap[c.id] || ""}
                  onChange={(e) => setCommentMap((prev) => ({ ...prev, [c.id]: e.target.value }))}
                  placeholder="Add comment / handoff note..."
                  className="flex-1 rounded border border-border bg-background px-2 py-1 text-xs"
                />
                <button
                  onClick={async () => {
                    const text = (commentMap[c.id] || "").trim();
                    if (!text) return;
                    await updateCase(c.id, { comment: text });
                    setCommentMap((prev) => ({ ...prev, [c.id]: "" }));
                  }}
                  className="rounded border border-border px-2 py-1 text-xs hover:bg-muted"
                >
                  Comment
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
