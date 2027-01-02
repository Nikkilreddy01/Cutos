"use client";

import React, { useCallback, useEffect, useState } from "react";
import { translate, type Locale } from "@/lib/i18n";

type TabId = "devtools" | "builder" | "users" | "dls" | "integrations" | "merge";

export default function StudioPage() {
  const [locale, setLocale] = useState<Locale>("en");
  const [tab, setTab] = useState<TabId>("devtools");
  const [msg, setMsg] = useState<string | null>(null);

  // Dev Tools SQL
  const [sql, setSql] = useState("SELECT timestamp, severity, category, hostname FROM clif_logs.security_events ORDER BY timestamp DESC LIMIT 10");
  const [sqlOut, setSqlOut] = useState<string>("");

  // Builder
  const [dashboards, setDashboards] = useState<Array<{ id: string; name: string; widgets: Array<{ id: string; title: string; metric: string; size: string }> }>>([]);
  const [dashName, setDashName] = useState("Custom SOC Board");
  const [widgetTitle, setWidgetTitle] = useState("Top Sources");
  const [widgetMetric, setWidgetMetric] = useState("top_sources");
  const [widgets, setWidgets] = useState<Array<{ id: string; title: string; metric: string; size: string }>>([
    { id: "w-1", title: "Events (24h)", metric: "events_24h", size: "sm" },
  ]);

  // Users
  const [users, setUsers] = useState<Array<{ id: string; username: string; role: string; tenant: string; enabled: boolean }>>([]);
  const [newUser, setNewUser] = useState("");
  const [newPass, setNewPass] = useState("");
  const [newRole, setNewRole] = useState("analyst");

  // DLS / FLS
  const [policies, setPolicies] = useState<Array<{ id: string; table: string; role: string; ddl: string; maskedFields: string[] }>>([]);
  const [polId, setPolId] = useState("tenant_read");
  const [polTable, setPolTable] = useState("security_events");
  const [polRole, setPolRole] = useState("auditor");
  const [polFilter, setPolFilter] = useState("severity >= 2");
  const [polMask, setPolMask] = useState("ip_address,user_id");

  // Sensor integrations
  const [sensorKind, setSensorKind] = useState("suricata_eve");
  const [sensorJson, setSensorJson] = useState('{"event_type":"tls","src_ip":"10.0.0.5","tls":{"sni":"example.test","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}');
  const [sensorEvents, setSensorEvents] = useState<Array<{ id: string; kind: string; hostname: string; summary: string; severity: string; ja4?: string }>>([]);

  // Case merge
  const [cases, setCases] = useState<Array<{ id: string; title: string; status: string; linkedAlertIds: string[] }>>([]);
  const [targetCaseId, setTargetCaseId] = useState("");
  const [sourceCaseId, setSourceCaseId] = useState("");

  const loadDashboards = useCallback(async () => {
    const r = await fetch("/api/dashboards");
    if (r.ok) {
      const d = (await r.json()) as { dashboards?: typeof dashboards };
      setDashboards(d.dashboards || []);
    }
  }, []);

  const loadUsers = useCallback(async () => {
    const r = await fetch("/api/users");
    if (r.ok) {
      const d = (await r.json()) as { users?: typeof users };
      setUsers(d.users || []);
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    const r = await fetch("/api/security-policies");
    if (r.ok) {
      const d = (await r.json()) as { policies?: typeof policies };
      setPolicies(d.policies || []);
    }
  }, []);

  const loadSensors = useCallback(async () => {
    const r = await fetch("/api/integrations/ingest");
    if (r.ok) {
      const d = (await r.json()) as { events?: typeof sensorEvents };
      setSensorEvents(d.events || []);
    }
  }, []);

  const loadCases = useCallback(async () => {
    const r = await fetch("/api/cases");
    if (r.ok) {
      const d = (await r.json()) as { cases?: typeof cases };
      setCases(d.cases || []);
    }
  }, []);

  useEffect(() => {
    if (tab === "builder") void loadDashboards();
    else if (tab === "users") void loadUsers();
    else if (tab === "dls") void loadPolicies();
    else if (tab === "integrations") void loadSensors();
    else if (tab === "merge") void loadCases();
  }, [tab, loadDashboards, loadUsers, loadPolicies, loadSensors, loadCases]);

  async function runSql(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/devtools", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sql }),
    });
    setSqlOut(JSON.stringify(await res.json(), null, 2));
  }

  async function saveDashboard() {
    const res = await fetch("/api/dashboards", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: dashName, widgets }),
    });
    setMsg(res.ok ? "Dashboard layout saved." : "Failed to save dashboard.");
    void loadDashboards();
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: newUser, password: newPass, role: newRole }),
    });
    const d = await res.json();
    setMsg(res.ok ? `Created user ${newUser}.` : d.error || "Failed to create user.");
    if (res.ok) {
      setNewUser("");
      setNewPass("");
      void loadUsers();
    }
  }

  async function savePolicy(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/security-policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: polId,
        table: polTable,
        role: polRole,
        row_filter_sql: polFilter,
        masked_fields: polMask.split(",").map((s) => s.trim()).filter(Boolean),
      }),
    });
    const d = await res.json();
    setMsg(res.ok ? "DLS/FLS policy saved." : d.error || "Failed to save policy.");
    void loadPolicies();
  }

  async function ingestSensor(e: React.FormEvent) {
    e.preventDefault();
    try {
      const payload = JSON.parse(sensorJson) as Record<string, unknown>;
      const res = await fetch("/api/integrations/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ kind: sensorKind, payload }),
      });
      const d = await res.json();
      setMsg(res.ok ? `Ingested ${sensorKind} event.` : d.error || "Failed to ingest.");
      void loadSensors();
    } catch {
      setMsg("Invalid JSON payload.");
    }
  }

  async function mergeCases(e: React.FormEvent) {
    e.preventDefault();
    if (!targetCaseId || !sourceCaseId || targetCaseId === sourceCaseId) {
      return setMsg("Select two distinct cases.");
    }
    const res = await fetch("/api/cases", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: targetCaseId, merge_from_case_id: sourceCaseId }),
    });
    const d = await res.json();
    setMsg(res.ok ? "Cases merged." : d.error || "Merge failed.");
    void loadCases();
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold text-foreground">{translate(locale, "studioTitle")}</h1>
          <p className="text-xs text-muted-foreground">
            Read-only SQL console, visual dashboard builder, multi-user admin, DLS/FLS policies, sensor integrations, and case merge.
          </p>
        </div>
        <select
          aria-label="Interface language"
          value={locale}
          onChange={(e) => setLocale(e.target.value as Locale)}
          className="rounded border border-border bg-background px-2 py-1 text-xs"
        >
          <option value="en">English (en)</option>
          <option value="es">Español (es)</option>
          <option value="hi">हिन्दी (hi)</option>
        </select>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-border pb-2" role="tablist" aria-label="Studio tabs">
        {([
          ["devtools", "devtools"],
          ["builder", "builder"],
          ["users", "users"],
          ["dls", "dls"],
          ["integrations", "integrations"],
          ["merge", "caseMerge"],
        ] as Array<[TabId, string]>).map(([id, key]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${tab === id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted hover:text-foreground"}`}
          >
            {translate(locale, key)}
          </button>
        ))}
      </div>

      {msg && (
        <div role="status" aria-live="polite" className="rounded border border-border bg-muted/50 px-3 py-2 text-xs">
          {msg}
        </div>
      )}

      {tab === "devtools" && (
        <form onSubmit={runSql} className="space-y-3 rounded-lg border border-border bg-card p-4">
          <textarea value={sql} onChange={(e) => setSql(e.target.value)} rows={4} className="w-full rounded border border-border bg-background p-2 font-mono text-xs" aria-label="Read-only ClickHouse SQL query" />
          <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">{translate(locale, "run")}</button>
          {sqlOut && <pre className="max-h-72 overflow-auto rounded bg-muted p-3 text-2xs">{sqlOut}</pre>}
        </form>
      )}

      {tab === "builder" && (
        <div className="space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <div className="flex flex-wrap gap-2">
            <input value={dashName} onChange={(e) => setDashName(e.target.value)} className="rounded border border-border bg-background px-2 py-1" placeholder="Dashboard name" />
            <input value={widgetTitle} onChange={(e) => setWidgetTitle(e.target.value)} className="rounded border border-border bg-background px-2 py-1" placeholder="Widget title" />
            <select value={widgetMetric} onChange={(e) => setWidgetMetric(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="events_24h">events_24h</option>
              <option value="alerts_by_severity">alerts_by_severity</option>
              <option value="top_mitre_techniques">top_mitre_techniques</option>
              <option value="top_sources">top_sources</option>
              <option value="open_cases">open_cases</option>
            </select>
            <button type="button" onClick={() => setWidgets((prev) => [...prev, { id: `w-${Date.now()}`, title: widgetTitle, metric: widgetMetric, size: "md" }])} className="rounded border border-border px-2.5 py-1">Add Widget</button>
            <button type="button" onClick={() => void saveDashboard()} className="rounded bg-primary px-3 py-1 text-primary-foreground">{translate(locale, "save")}</button>
          </div>
          <div className="grid gap-2 md:grid-cols-3">
            {widgets.map((w, idx) => (
              <div key={w.id} className="rounded border border-border p-3">
                <div className="font-semibold">{w.title}</div>
                <div className="text-2xs text-muted-foreground">{w.metric} ({w.size})</div>
                <div className="mt-2 flex gap-1">
                  <button type="button" onClick={() => idx > 0 && setWidgets((p) => { const c = [...p]; [c[idx - 1], c[idx]] = [c[idx], c[idx - 1]]; return c; })} className="rounded border border-border px-1.5 py-0.5">↑</button>
                  <button type="button" onClick={() => setWidgets((p) => p.filter((x) => x.id !== w.id))} className="rounded border border-border px-1.5 py-0.5">Remove</button>
                </div>
              </div>
            ))}
          </div>
          <div className="text-2xs text-muted-foreground">Saved layouts: {dashboards.map((d) => d.name).join(", ") || "none"}</div>
        </div>
      )}

      {tab === "users" && (
        <div className="space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <form onSubmit={createUser} className="flex flex-wrap gap-2">
            <input value={newUser} onChange={(e) => setNewUser(e.target.value)} required placeholder="Username" className="rounded border border-border bg-background px-2 py-1" />
            <input type="password" value={newPass} onChange={(e) => setNewPass(e.target.value)} required placeholder="Password (12+ chars)" className="rounded border border-border bg-background px-2 py-1" />
            <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="read_only">read_only</option>
              <option value="auditor">auditor</option>
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
            </select>
            <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground">Create User</button>
          </form>
          <div className="space-y-1">
            {users.map((u) => (
              <div key={u.id} className="flex justify-between rounded border border-border px-3 py-1.5">
                <span className="font-mono">{u.username}</span>
                <span>{u.role} · {u.tenant} · {u.enabled ? "active" : "disabled"}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "dls" && (
        <div className="space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <form onSubmit={savePolicy} className="grid gap-2 md:grid-cols-5">
            <input value={polId} onChange={(e) => setPolId(e.target.value)} required placeholder="policy_id" className="rounded border border-border bg-background px-2 py-1" />
            <select value={polTable} onChange={(e) => setPolTable(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="security_events">security_events</option>
              <option value="raw_logs">raw_logs</option>
              <option value="process_events">process_events</option>
              <option value="network_events">network_events</option>
            </select>
            <select value={polRole} onChange={(e) => setPolRole(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="auditor">auditor</option>
              <option value="analyst">analyst</option>
              <option value="read_only">read_only</option>
            </select>
            <input value={polFilter} onChange={(e) => setPolFilter(e.target.value)} placeholder="Row filter SQL" className="rounded border border-border bg-background px-2 py-1" />
            <input value={polMask} onChange={(e) => setPolMask(e.target.value)} placeholder="Masked fields" className="rounded border border-border bg-background px-2 py-1" />
            <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground md:col-span-5 md:w-fit">Save Policy &amp; Generate DDL</button>
          </form>
          {policies.map((p) => (
            <pre key={p.id} className="overflow-x-auto rounded bg-muted p-2 text-2xs">{p.ddl} -- mask: {p.maskedFields.join(", ")}</pre>
          ))}
        </div>
      )}

      {tab === "integrations" && (
        <div className="space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <form onSubmit={ingestSensor} className="space-y-2">
            <select value={sensorKind} onChange={(e) => setSensorKind(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              {["fim", "host_inventory", "vulnerability", "sca_assessment", "rootcheck", "malware_yara", "malware_clamav", "suricata_eve", "zeek", "agentless_poll", "command_diff"].map((k) => (
                <option key={k} value={k}>{k}</option>
              ))}
            </select>
            <textarea value={sensorJson} onChange={(e) => setSensorJson(e.target.value)} rows={4} className="w-full rounded border border-border bg-background p-2 font-mono text-xs" />
            <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground">Ingest Sample Event</button>
          </form>
          <div className="space-y-1">
            {sensorEvents.slice(0, 15).map((ev) => (
              <div key={ev.id} className="rounded border border-border px-3 py-1.5">
                <strong>{ev.kind}</strong> · {ev.hostname} · {ev.summary} {ev.ja4 ? `· JA4=${ev.ja4}` : ""}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "merge" && (
        <form onSubmit={mergeCases} className="space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <p className="text-muted-foreground">Merge duplicate cases (combines linked alert IDs and marks the source case closed).</p>
          <div className="grid gap-2 md:grid-cols-2">
            <select value={targetCaseId} onChange={(e) => setTargetCaseId(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="">Select target case…</option>
              {cases.map((c) => <option key={c.id} value={c.id}>{c.title} ({c.id})</option>)}
            </select>
            <select value={sourceCaseId} onChange={(e) => setSourceCaseId(e.target.value)} className="rounded border border-border bg-background px-2 py-1">
              <option value="">Select duplicate source case…</option>
              {cases.map((c) => <option key={c.id} value={c.id}>{c.title} ({c.id})</option>)}
            </select>
          </div>
          <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground">Merge Cases</button>
        </form>
      )}
    </div>
  );
}
