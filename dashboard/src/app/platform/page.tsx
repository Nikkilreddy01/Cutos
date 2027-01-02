"use client";

import React, { useCallback, useEffect, useState } from "react";

type TabId = "storage" | "connectors" | "lookups" | "handoff" | "preferences" | "config" | "dlq";

interface StoragePayload {
  available: boolean;
  error: string | null;
  tables: Array<Record<string, unknown>>;
  disks: Array<Record<string, unknown>>;
  merges: Array<Record<string, unknown>>;
  partitions: Array<Record<string, unknown>>;
  metering: {
    tenant_id: string;
    compressed_gb: number;
    uncompressed_gb: number;
    compression_ratio: number | null;
    usd_per_gb_month: number;
    estimated_monthly_storage_usd: number;
  };
  retention_policies: Array<{ table: string; hot_days: number; cold_days: number; codec: string; updated_at: string }>;
  backup_status: {
    last_backup_at: string | null;
    last_backup_size_mb: number | null;
    last_restore_drill_at: string | null;
    last_restore_verified: boolean;
    notes: string;
  };
}

interface ConnectorsPayload {
  catalog: Array<{ id: string; name: string; category: string; format: string; auth_method: string; collector?: string }>;
  drafts: Array<{ id: string; connector_id: string; label: string; status: string; created_at: string }>;
  decoders: Array<{ section: string; name: string; preview: string }>;
  syslog_sink: { enabled: boolean; host: string; port: number; protocol: "tcp" | "udp" | "tls"; facility: string; minSeverity: string };
  syslog_yaml: string;
}

interface LookupItem {
  name: string;
  kind: string;
  entries: string[];
  updated_at?: string;
}

interface HandoffPayload {
  notes: Array<{ id: string; shift: string; author: string; summary: string; created_at: string }>;
  watchlist: Array<{ id: string; kind: string; value: string; reason: string; risk: string; added_by: string }>;
}

const TABS: Array<{ id: TabId; label: string }> = [
  { id: "storage", label: "Storage & Cost" },
  { id: "connectors", label: "Connectors & Decoders" },
  { id: "lookups", label: "CDB Lookups" },
  { id: "handoff", label: "Handoff & Watchlist" },
  { id: "preferences", label: "Alert Prefs" },
  { id: "config", label: "Config & Roles" },
  { id: "dlq", label: "Webhook DLQ" },
];

export default function PlatformPage() {
  const [tab, setTab] = useState<TabId>("storage");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [storage, setStorage] = useState<StoragePayload | null>(null);
  const [connectors, setConnectors] = useState<ConnectorsPayload | null>(null);
  const [lookups, setLookups] = useState<LookupItem[]>([]);
  const [handoff, setHandoff] = useState<HandoffPayload>({ notes: [], watchlist: [] });
  const [dlq, setDlq] = useState<Array<Record<string, unknown>>>([]);
  const [roleMappings, setRoleMappings] = useState<Array<{ id: string; idp_group: string; cutos_role: string; tenant: string }>>([]);

  // Forms
  const [ddlTable, setDdlTable] = useState("raw_logs");
  const [hotDays, setHotDays] = useState(30);
  const [coldDays, setColdDays] = useState(90);
  const [codec, setCodec] = useState("ZSTD(3)");
  const [previewDdl, setPreviewDdl] = useState("");

  const [selectedConn, setSelectedConn] = useState("aws-cloudtrail");
  const [connLabel, setConnLabel] = useState("");
  const [syslogHost, setSyslogHost] = useState("siem-upstream.example.internal");
  const [syslogPort, setSyslogPort] = useState(6514);
  const [syslogProto, setSyslogProto] = useState<"tcp" | "udp" | "tls">("tls");
  const [syslogEnabled, setSyslogEnabled] = useState(false);

  const [lookupName, setLookupName] = useState("");
  const [lookupKind, setLookupKind] = useState("ip");
  const [lookupEntries, setLookupEntries] = useState("");

  const [noteShift, setNoteShift] = useState("day");
  const [noteSummary, setNoteSummary] = useState("");
  const [watchKind, setWatchKind] = useState("host");
  const [watchValue, setWatchValue] = useState("");
  const [watchReason, setWatchReason] = useState("");

  const [prefMinSev, setPrefMinSev] = useState("high");
  const [prefDigest, setPrefDigest] = useState("instant");
  const [prefQuiet, setPrefQuiet] = useState(false);

  const [cfgFormat, setCfgFormat] = useState<"yaml" | "json">("yaml");
  const [cfgText, setCfgText] = useState("server:\n  port: 8443\n");
  const [cfgResult, setCfgResult] = useState<{ valid: boolean; errors: string[]; warnings: string[] } | null>(null);

  const loadStorage = useCallback(async () => {
    const res = await fetch("/api/storage");
    if (res.ok) setStorage((await res.json()) as StoragePayload);
  }, []);

  const loadConnectors = useCallback(async () => {
    const res = await fetch("/api/connectors");
    if (res.ok) {
      const data = (await res.json()) as ConnectorsPayload;
      setConnectors(data);
      setSyslogHost(data.syslog_sink.host);
      setSyslogPort(data.syslog_sink.port);
      setSyslogProto(data.syslog_sink.protocol);
      setSyslogEnabled(data.syslog_sink.enabled);
    }
  }, []);

  const loadLookups = useCallback(async () => {
    const res = await fetch("/api/lookups");
    if (res.ok) {
      const data = (await res.json()) as { lists?: LookupItem[] };
      setLookups(Array.isArray(data.lists) ? data.lists : []);
    }
  }, []);

  const loadHandoff = useCallback(async () => {
    const res = await fetch("/api/handoff");
    if (res.ok) setHandoff((await res.json()) as HandoffPayload);
  }, []);

  const loadPrefs = useCallback(async () => {
    const res = await fetch("/api/preferences");
    if (res.ok) {
      const data = (await res.json()) as { preferences?: { min_severity: string; digest_frequency: string; quiet_hours_enabled: boolean } };
      if (data.preferences) {
        setPrefMinSev(data.preferences.min_severity);
        setPrefDigest(data.preferences.digest_frequency);
        setPrefQuiet(data.preferences.quiet_hours_enabled);
      }
    }
  }, []);

  const loadConfig = useCallback(async () => {
    const res = await fetch("/api/config-validate");
    if (res.ok) {
      const data = (await res.json()) as { mappings?: Array<{ id: string; idp_group: string; cutos_role: string; tenant: string }> };
      setRoleMappings(Array.isArray(data.mappings) ? data.mappings : []);
    }
  }, []);

  const loadDlq = useCallback(async () => {
    const res = await fetch("/api/routing");
    if (res.ok) {
      const data = (await res.json()) as { failed_deliveries?: Array<Record<string, unknown>> };
      setDlq(Array.isArray(data.failed_deliveries) ? data.failed_deliveries : []);
    }
  }, []);

  useEffect(() => {
    if (tab === "storage") void loadStorage();
    else if (tab === "connectors") void loadConnectors();
    else if (tab === "lookups") void loadLookups();
    else if (tab === "handoff") void loadHandoff();
    else if (tab === "preferences") void loadPrefs();
    else if (tab === "config") void loadConfig();
    else if (tab === "dlq") void loadDlq();
  }, [tab, loadStorage, loadConnectors, loadLookups, loadHandoff, loadPrefs, loadConfig, loadDlq]);

  async function saveRetention(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    const res = await fetch("/api/storage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "save_retention", table: ddlTable, hot_days: hotDays, cold_days: coldDays, codec }),
    });
    const data = await res.json();
    if (!res.ok) return setStatusMsg(data.error || "Failed to save policy");
    setPreviewDdl(String(data.preview_ddl || ""));
    setStatusMsg("Retention plan saved (dry-run DDL only — apply via migration runner).");
    void loadStorage();
  }

  async function saveSyslog(e: React.FormEvent) {
    e.preventDefault();
    setStatusMsg(null);
    const res = await fetch("/api/connectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "save_syslog_sink",
        config: { enabled: syslogEnabled, host: syslogHost, port: syslogPort, protocol: syslogProto, facility: "local6", minSeverity: "medium" },
      }),
    });
    const data = await res.json();
    if (!res.ok) return setStatusMsg(data.error || "Invalid syslog sink");
    setStatusMsg("Syslog forwarding template updated (GitOps rollout required to apply to Vector).");
    void loadConnectors();
  }

  async function createDraft(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/connectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "onboard_draft", connector_id: selectedConn, label: connLabel }),
    });
    if (res.ok) {
      setConnLabel("");
      setStatusMsg("Connector draft recorded — marked needs_deployment_creds.");
      void loadConnectors();
    }
  }

  async function saveLookup(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/lookups", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: lookupName,
        kind: lookupKind,
        entries: lookupEntries.split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean),
      }),
    });
    if (res.ok) {
      setLookupName("");
      setLookupEntries("");
      setStatusMsg("CDB lookup list updated.");
      void loadLookups();
    }
  }

  async function addNote(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/handoff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "note", shift: noteShift, summary: noteSummary }),
    });
    if (res.ok) {
      setNoteSummary("");
      setStatusMsg("Shift handoff note saved.");
      void loadHandoff();
    }
  }

  async function addWatch(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/handoff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "watchlist", kind: watchKind, value: watchValue, reason: watchReason, risk: "high" }),
    });
    if (res.ok) {
      setWatchValue("");
      setWatchReason("");
      setStatusMsg("Watchlist entry pinned.");
      void loadHandoff();
    }
  }

  async function savePrefs(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/preferences", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ min_severity: prefMinSev, digest_frequency: prefDigest, quiet_hours_enabled: prefQuiet, channels: ["in_app", "email"] }),
    });
    setStatusMsg(res.ok ? "Personal notification preferences saved." : "Failed to save preferences.");
  }

  async function validateCfg(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch("/api/config-validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "validate_config", format: cfgFormat, content: cfgText }),
    });
    const data = await res.json();
    setCfgResult({ valid: Boolean(data.valid), errors: data.errors || [], warnings: data.warnings || [] });
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-foreground">Platform Ops &amp; Storage</h1>
        <p className="text-xs text-muted-foreground">
          ClickHouse partitions &amp; retention, Vector decoders &amp; syslog output, connector onboarding, CDB lookups, shift handoff, and config validation.
        </p>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-border pb-2" role="tablist" aria-label="Platform operations tabs">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              tab === t.id ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted hover:text-foreground"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {statusMsg && (
        <div className="rounded-md border border-border bg-muted/50 px-3 py-2 text-xs text-foreground">
          {statusMsg}
        </div>
      )}

      {tab === "storage" && (
        <div className="space-y-4">
          {storage && !storage.available && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              ClickHouse live metrics unavailable ({storage.error || "offline"}). Showing saved policies &amp; backup status only.
            </div>
          )}
          {storage && (
            <div className="grid gap-3 md:grid-cols-4">
              <div className="rounded-lg border border-border bg-card p-3">
                <div className="text-2xs uppercase text-muted-foreground">Tenant</div>
                <div className="mt-1 text-sm font-semibold">{storage.metering.tenant_id}</div>
              </div>
              <div className="rounded-lg border border-border bg-card p-3">
                <div className="text-2xs uppercase text-muted-foreground">Compressed Storage</div>
                <div className="mt-1 text-sm font-semibold">{storage.metering.compressed_gb} GB</div>
              </div>
              <div className="rounded-lg border border-border bg-card p-3">
                <div className="text-2xs uppercase text-muted-foreground">Compression Ratio</div>
                <div className="mt-1 text-sm font-semibold">{storage.metering.compression_ratio ?? "—"}x</div>
              </div>
              <div className="rounded-lg border border-border bg-card p-3">
                <div className="text-2xs uppercase text-muted-foreground">Est. Monthly Cost</div>
                <div className="mt-1 text-sm font-semibold">${storage.metering.estimated_monthly_storage_usd}</div>
              </div>
            </div>
          )}

          <form onSubmit={saveRetention} className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">Retention &amp; Compression DDL Planner (Admin)</h2>
            <div className="grid gap-3 md:grid-cols-4">
              <select value={ddlTable} onChange={(e) => setDdlTable(e.target.value)} className="rounded border border-border bg-background px-2 py-1.5 text-xs">
                <option value="raw_logs">raw_logs</option>
                <option value="security_events">security_events</option>
                <option value="process_events">process_events</option>
                <option value="network_events">network_events</option>
              </select>
              <input type="number" min={1} max={3650} value={hotDays} onChange={(e) => setHotDays(Number(e.target.value))} className="rounded border border-border bg-background px-2 py-1.5 text-xs" placeholder="Hot days" />
              <input type="number" min={1} max={3650} value={coldDays} onChange={(e) => setColdDays(Number(e.target.value))} className="rounded border border-border bg-background px-2 py-1.5 text-xs" placeholder="Cold days" />
              <select value={codec} onChange={(e) => setCodec(e.target.value)} className="rounded border border-border bg-background px-2 py-1.5 text-xs">
                <option value="LZ4">LZ4</option>
                <option value="ZSTD(3)">ZSTD(3)</option>
                <option value="ZSTD(6)">ZSTD(6)</option>
              </select>
            </div>
            <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">
              Save Plan &amp; Preview DDL
            </button>
            {previewDdl && <pre className="overflow-x-auto rounded bg-muted p-2 text-2xs">{previewDdl}</pre>}
          </form>

          {storage && (
            <div className="rounded-lg border border-border bg-card p-4 text-xs">
              <h2 className="mb-1 text-sm font-semibold">Backup &amp; Restore Drill Status</h2>
              <p className="text-muted-foreground">{storage.backup_status.notes}</p>
              <div className="mt-2 grid gap-2 md:grid-cols-3">
                <div>Last backup: <span className="font-mono">{storage.backup_status.last_backup_at || "none"}</span></div>
                <div>Last restore drill: <span className="font-mono">{storage.backup_status.last_restore_drill_at || "none"}</span></div>
                <div>Verified: <span className="font-semibold">{storage.backup_status.last_restore_verified ? "Yes" : "No"}</span></div>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "connectors" && connectors && (
        <div className="space-y-4">
          <form onSubmit={createDraft} className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">Connector Onboarding Wizard</h2>
            <div className="grid gap-3 md:grid-cols-3">
              <select value={selectedConn} onChange={(e) => setSelectedConn(e.target.value)} className="rounded border border-border bg-background px-2 py-1.5 text-xs">
                {connectors.catalog.map((c) => (
                  <option key={c.id} value={c.id}>{c.name} ({c.category})</option>
                ))}
              </select>
              <input value={connLabel} onChange={(e) => setConnLabel(e.target.value)} required placeholder="Source label (e.g. prod-aws-us-east)" className="rounded border border-border bg-background px-2 py-1.5 text-xs" />
              <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">
                Create Draft
              </button>
            </div>
          </form>

          <form onSubmit={saveSyslog} className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">Upstream Syslog Forwarding Sink (Vector YAML)</h2>
            <div className="grid gap-3 md:grid-cols-4">
              <input value={syslogHost} onChange={(e) => setSyslogHost(e.target.value)} className="rounded border border-border bg-background px-2 py-1.5 text-xs" />
              <input type="number" min={1} max={65535} value={syslogPort} onChange={(e) => setSyslogPort(Number(e.target.value))} className="rounded border border-border bg-background px-2 py-1.5 text-xs" />
              <select value={syslogProto} onChange={(e) => setSyslogProto(e.target.value as "tcp" | "udp" | "tls")} className="rounded border border-border bg-background px-2 py-1.5 text-xs">
                <option value="tls">TLS</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <label className="flex items-center gap-2 text-xs">
                <input type="checkbox" checked={syslogEnabled} onChange={(e) => setSyslogEnabled(e.target.checked)} />
                Enabled
              </label>
            </div>
            <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">
              Save &amp; Render YAML
            </button>
            <pre className="overflow-x-auto rounded bg-muted p-3 text-2xs">{connectors.syslog_yaml}</pre>
          </form>

          <div className="rounded-lg border border-border bg-card p-4">
            <h2 className="mb-2 text-sm font-semibold">Vector Decoders &amp; Pipeline Stages ({connectors.decoders.length})</h2>
            <div className="space-y-2">
              {connectors.decoders.slice(0, 12).map((d) => (
                <details key={`${d.section}-${d.name}`} className="rounded border border-border px-3 py-2 text-xs">
                  <summary className="cursor-pointer font-medium">{d.section}.{d.name}</summary>
                  <pre className="mt-2 overflow-x-auto rounded bg-muted p-2 text-2xs">{d.preview}</pre>
                </details>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "lookups" && (
        <div className="space-y-4">
          <form onSubmit={saveLookup} className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">CDB Lookup List Editor</h2>
            <div className="grid gap-3 md:grid-cols-2">
              <input value={lookupName} onChange={(e) => setLookupName(e.target.value)} required placeholder="List name (e.g. corp_egress_ips)" className="rounded border border-border bg-background px-2 py-1.5 text-xs" />
              <select value={lookupKind} onChange={(e) => setLookupKind(e.target.value)} className="rounded border border-border bg-background px-2 py-1.5 text-xs">
                <option value="ip">IP</option>
                <option value="user">User</option>
                <option value="domain">Domain</option>
                <option value="hash">Hash</option>
                <option value="asset_label">Asset Label</option>
              </select>
            </div>
            <textarea value={lookupEntries} onChange={(e) => setLookupEntries(e.target.value)} rows={3} placeholder="One value per line or comma-separated" className="w-full rounded border border-border bg-background p-2 text-xs" />
            <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">Save Lookup List</button>
          </form>
          <div className="space-y-2">
            {lookups.map((item) => (
              <div key={item.name} className="rounded border border-border bg-card p-3 text-xs">
                <div className="font-semibold">{item.name} <span className="text-muted-foreground">({item.kind})</span></div>
                <div className="mt-1 font-mono text-2xs text-muted-foreground">{(item.entries || []).join(", ") || "empty"}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "handoff" && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">Shift Handoff Notes</h2>
            <form onSubmit={addNote} className="space-y-2">
              <select value={noteShift} onChange={(e) => setNoteShift(e.target.value)} className="rounded border border-border bg-background px-2 py-1 text-xs">
                <option value="day">Day</option>
                <option value="swing">Swing</option>
                <option value="night">Night</option>
              </select>
              <textarea value={noteSummary} onChange={(e) => setNoteSummary(e.target.value)} required rows={3} placeholder="Active incidents, pending approvals, noisy rules..." className="w-full rounded border border-border bg-background p-2 text-xs" />
              <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">Post Note</button>
            </form>
            <div className="space-y-2">
              {handoff.notes.map((n) => (
                <div key={n.id} className="rounded border border-border p-2 text-xs">
                  <div className="text-2xs text-muted-foreground">{n.shift.toUpperCase()} · {n.author} · {n.created_at}</div>
                  <p className="mt-1">{n.summary}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="space-y-3 rounded-lg border border-border bg-card p-4">
            <h2 className="text-sm font-semibold">High-Risk Watchlist</h2>
            <form onSubmit={addWatch} className="space-y-2">
              <div className="flex gap-2">
                <select value={watchKind} onChange={(e) => setWatchKind(e.target.value)} className="rounded border border-border bg-background px-2 py-1 text-xs">
                  <option value="host">Host</option>
                  <option value="user">User</option>
                  <option value="ip">IP</option>
                  <option value="domain">Domain</option>
                </select>
                <input value={watchValue} onChange={(e) => setWatchValue(e.target.value)} required placeholder="Identifier" className="flex-1 rounded border border-border bg-background px-2 py-1 text-xs" />
              </div>
              <input value={watchReason} onChange={(e) => setWatchReason(e.target.value)} placeholder="Reason for pinning" className="w-full rounded border border-border bg-background px-2 py-1 text-xs" />
              <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">Pin Entity</button>
            </form>
            <div className="space-y-2">
              {handoff.watchlist.map((w) => (
                <div key={w.id} className="rounded border border-border p-2 text-xs">
                  <div className="font-mono font-semibold">{w.kind}: {w.value}</div>
                  <div className="text-2xs text-muted-foreground">{w.reason || "No reason"} · by {w.added_by}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "preferences" && (
        <form onSubmit={savePrefs} className="max-w-md space-y-3 rounded-lg border border-border bg-card p-4 text-xs">
          <h2 className="text-sm font-semibold">Personal Notification Preferences</h2>
          <label className="block">
            <span className="text-muted-foreground">Minimum severity</span>
            <select value={prefMinSev} onChange={(e) => setPrefMinSev(e.target.value)} className="mt-1 block w-full rounded border border-border bg-background px-2 py-1.5">
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </label>
          <label className="block">
            <span className="text-muted-foreground">Digest frequency</span>
            <select value={prefDigest} onChange={(e) => setPrefDigest(e.target.value)} className="mt-1 block w-full rounded border border-border bg-background px-2 py-1.5">
              <option value="instant">Instant</option>
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
            </select>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={prefQuiet} onChange={(e) => setPrefQuiet(e.target.checked)} />
            Enable quiet hours (22:00–06:00 UTC)
          </label>
          <button type="submit" className="rounded bg-primary px-3 py-1.5 font-medium text-primary-foreground">Save Preferences</button>
        </form>
      )}

      {tab === "config" && (
        <div className="space-y-4">
          <form onSubmit={validateCfg} className="space-y-3 rounded-lg border border-border bg-card p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Central Config Validator</h2>
              <select value={cfgFormat} onChange={(e) => setCfgFormat(e.target.value as "yaml" | "json")} className="rounded border border-border bg-background px-2 py-1 text-xs">
                <option value="yaml">YAML</option>
                <option value="json">JSON</option>
              </select>
            </div>
            <textarea value={cfgText} onChange={(e) => setCfgText(e.target.value)} rows={6} className="w-full rounded border border-border bg-background p-2 font-mono text-xs" />
            <button type="submit" className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">Validate Config</button>
            {cfgResult && (
              <div className="rounded border border-border bg-muted/50 p-2 text-xs">
                <div className="font-semibold">{cfgResult.valid ? "Valid" : "Invalid"}</div>
                {cfgResult.errors.map((err) => <div key={err} className="text-destructive">Error: {err}</div>)}
                {cfgResult.warnings.map((w) => <div key={w} className="text-amber-600 dark:text-amber-300">Warning: {w}</div>)}
              </div>
            )}
          </form>

          <div className="rounded-lg border border-border bg-card p-4 text-xs">
            <h2 className="mb-2 text-sm font-semibold">IdP Group → Cutos Role Mappings</h2>
            <div className="space-y-1">
              {roleMappings.map((m) => (
                <div key={m.id} className="flex items-center justify-between rounded border border-border px-3 py-1.5">
                  <span className="font-mono">{m.idp_group}</span>
                  <span>→ <strong>{m.cutos_role}</strong> ({m.tenant})</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === "dlq" && (
        <div className="rounded-lg border border-border bg-card p-4 text-xs">
          <h2 className="mb-2 text-sm font-semibold">Outbound Webhook Failed-Delivery Queue (DLQ)</h2>
          {dlq.length === 0 ? (
            <p className="text-muted-foreground">No failed outbound webhook deliveries recorded.</p>
          ) : (
            <pre className="overflow-x-auto rounded bg-muted p-2 text-2xs">{JSON.stringify(dlq, null, 2)}</pre>
          )}
        </div>
      )}
    </div>
  );
}
