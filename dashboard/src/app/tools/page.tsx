"use client";

import { useEffect, useState, useCallback } from "react";
import { Wrench, KeyRound, ScrollText, Bookmark, ShieldCheck } from "lucide-react";
import { decodePayload, type DecodeMode } from "@/lib/decoder";

interface AuditRow {
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  target: string;
  outcome: string;
  eventHash: string;
}

interface ApiKeyRow {
  id: string;
  name: string;
  prefix: string;
  role: string;
  expiresAt: string;
  revokedAt?: string;
}

interface SavedSearchRow {
  id: string;
  name: string;
  query: string;
}

const ROLE_RANK: Record<string, number> = { read_only: 0, auditor: 1, analyst: 2, admin: 3 };
const ENDPOINT_POLICY: Record<string, string> = {
  "GET /api/rules": "auditor",
  "PUT /api/rules": "analyst",
  "POST /api/cases": "analyst",
  "GET /api/audit": "auditor",
  "POST /api/api-keys": "admin",
  "POST /api/soar/playbooks": "analyst",
  "GET /api/compliance": "auditor",
};

export default function ToolsPage() {
  const [tab, setTab] = useState<"decoder" | "audit" | "keys" | "searches" | "rbac">("decoder");

  const [mode, setMode] = useState<DecodeMode>("powershell_b64");
  const [rawInput, setRawInput] = useState("");
  const [decoded, setDecoded] = useState("");
  const [decodeErr, setDecodeErr] = useState("");

  const [auditRows, setAuditRows] = useState<AuditRow[]>([]);
  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyRole, setNewKeyRole] = useState("auditor");
  const [revealedToken, setRevealedToken] = useState("");
  const [searches, setSearches] = useState<SavedSearchRow[]>([]);
  const [searchName, setSearchName] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [testRole, setTestRole] = useState("auditor");
  const [testEndpoint, setTestEndpoint] = useState("PUT /api/rules");
  const [msg, setMsg] = useState("");

  const loadTabData = useCallback(async () => {
    setMsg("");
    if (tab === "audit") {
      const r = await fetch("/api/audit", { cache: "no-store" });
      if (r.ok) setAuditRows((await r.json()).events || []);
      else setMsg(`Audit load failed (HTTP ${r.status})`);
    } else if (tab === "keys") {
      const r = await fetch("/api/api-keys", { cache: "no-store" });
      if (r.ok) setKeys((await r.json()).keys || []);
      else setMsg(`API keys require admin role (HTTP ${r.status})`);
    } else if (tab === "searches") {
      const r = await fetch("/api/saved-searches", { cache: "no-store" });
      if (r.ok) setSearches((await r.json()).searches || []);
      else setMsg(`Saved searches failed (HTTP ${r.status})`);
    }
  }, [tab]);

  useEffect(() => {
    loadTabData();
  }, [loadTabData]);

  const runDecode = () => {
    setDecodeErr("");
    try {
      setDecoded(decodePayload(mode, rawInput));
    } catch (e) {
      setDecodeErr(e instanceof Error ? e.message : "Decode error");
      setDecoded("");
    }
  };

  const createKey = async () => {
    if (!newKeyName.trim()) return;
    const r = await fetch("/api/api-keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: newKeyName, role: newKeyRole, expires_days: 30 }),
    });
    const d = await r.json();
    if (!r.ok) {
      setMsg(d.error || `HTTP ${r.status}`);
      return;
    }
    setRevealedToken(d.token || "");
    setNewKeyName("");
    await loadTabData();
  };

  const saveSearch = async () => {
    if (!searchName.trim() || !searchQuery.trim()) return;
    const r = await fetch("/api/saved-searches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: searchName, query: searchQuery }),
    });
    if (!r.ok) {
      setMsg(`Failed (HTTP ${r.status})`);
      return;
    }
    setSearchName("");
    setSearchQuery("");
    await loadTabData();
  };

  const requiredRole = ENDPOINT_POLICY[testEndpoint] || "admin";
  const rbacAllowed = (ROLE_RANK[testRole] ?? -1) >= (ROLE_RANK[requiredRole] ?? 99);

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="flex items-center gap-2 text-xl font-semibold">
          <Wrench className="h-5 w-5 text-primary" /> Analyst Tools & Admin Console
        </h1>
        <div className="flex flex-wrap gap-2">
          {[
            ["decoder", "Decoder", Wrench],
            ["audit", "Audit Log", ScrollText],
            ["keys", "API Keys", KeyRound],
            ["searches", "Saved Searches", Bookmark],
            ["rbac", "RBAC Tester", ShieldCheck],
          ].map(([id, label, Icon]) => {
            const C = Icon as React.ElementType;
            return (
              <button
                key={id as string}
                onClick={() => setTab(id as typeof tab)}
                className={`flex items-center gap-1 rounded-md px-3 py-1.5 text-xs ${tab === id ? "bg-primary text-primary-foreground" : "border border-border text-muted-foreground"}`}
              >
                <C className="h-3.5 w-3.5" /> {label as string}
              </button>
            );
          })}
        </div>
      </div>

      {msg && <div className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">{msg}</div>}

      {tab === "decoder" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <select value={mode} onChange={(e) => setMode(e.target.value as DecodeMode)} className="rounded border border-border bg-background px-3 py-1.5 text-sm">
              <option value="powershell_b64">PowerShell -enc (UTF-16LE Base64)</option>
              <option value="base64">Base64</option>
              <option value="hex">Hex</option>
              <option value="url">URL Decode</option>
              <option value="jwt">JWT Inspector</option>
            </select>
            <button onClick={runDecode} className="rounded bg-primary px-4 py-1.5 text-sm text-primary-foreground">Decode</button>
          </div>
          <textarea value={rawInput} onChange={(e) => setRawInput(e.target.value)} rows={5} placeholder="Paste encoded payload..." className="w-full rounded border border-border bg-background p-3 font-mono text-xs" />
          {decodeErr && <div className="text-xs text-destructive">{decodeErr}</div>}
          {decoded && <pre className="overflow-x-auto rounded border border-border bg-card p-3 font-mono text-xs">{decoded}</pre>}
        </div>
      )}

      {tab === "audit" && (
        <div className="overflow-x-auto rounded border border-border">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-card/60 uppercase text-muted-foreground">
              <tr><th className="px-3 py-2">Time</th><th className="px-3 py-2">Actor</th><th className="px-3 py-2">Action</th><th className="px-3 py-2">Target</th><th className="px-3 py-2">Outcome</th><th className="px-3 py-2">Hash</th></tr>
            </thead>
            <tbody className="divide-y divide-border">
              {auditRows.length === 0 ? <tr><td className="px-3 py-3 text-muted-foreground" colSpan={6}>No audit events recorded in this worker yet.</td></tr> : auditRows.map((a) => (
                <tr key={a.eventHash}><td className="px-3 py-2">{a.timestamp}</td><td className="px-3 py-2">{a.actor} ({a.role})</td><td className="px-3 py-2">{a.action}</td><td className="px-3 py-2">{a.target}</td><td className="px-3 py-2">{a.outcome}</td><td className="px-3 py-2 font-mono">{a.eventHash.slice(0, 10)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "keys" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <input value={newKeyName} onChange={(e) => setNewKeyName(e.target.value)} placeholder="Key name" className="rounded border border-border bg-background px-3 py-1.5 text-sm" />
            <select value={newKeyRole} onChange={(e) => setNewKeyRole(e.target.value)} className="rounded border border-border bg-background px-3 py-1.5 text-sm">
              <option value="read_only">read_only</option><option value="auditor">auditor</option><option value="analyst">analyst</option><option value="admin">admin</option>
            </select>
            <button onClick={createKey} className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground">Create Key</button>
          </div>
          {revealedToken && <div className="rounded border border-emerald-500/40 bg-emerald-500/10 p-3 font-mono text-xs">Save now (shown once): {revealedToken}</div>}
          <ul className="space-y-2 text-xs">
            {keys.map((k) => <li key={k.id} className="flex items-center justify-between rounded border border-border p-2"><span><strong>{k.name}</strong> · {k.prefix}… · {k.role} · {k.revokedAt ? "revoked" : `expires ${k.expiresAt}`}</span></li>)}
          </ul>
        </div>
      )}

      {tab === "searches" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <input value={searchName} onChange={(e) => setSearchName(e.target.value)} placeholder="Name" className="rounded border border-border bg-background px-3 py-1.5 text-sm" />
            <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Query text" className="flex-1 rounded border border-border bg-background px-3 py-1.5 text-sm" />
            <button onClick={saveSearch} className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground">Save</button>
          </div>
          <ul className="space-y-2 text-xs">
            {searches.map((s) => <li key={s.id} className="rounded border border-border p-2"><strong>{s.name}</strong>: <code>{s.query}</code></li>)}
          </ul>
        </div>
      )}

      {tab === "rbac" && (
        <div className="space-y-3 rounded-lg border border-border p-4 text-sm">
          <div className="flex flex-wrap gap-2">
            <select value={testRole} onChange={(e) => setTestRole(e.target.value)} className="rounded border border-border bg-background px-3 py-1.5">
              <option value="read_only">read_only</option><option value="auditor">auditor</option><option value="analyst">analyst</option><option value="admin">admin</option>
            </select>
            <select value={testEndpoint} onChange={(e) => setTestEndpoint(e.target.value)} className="rounded border border-border bg-background px-3 py-1.5">
              {Object.keys(ENDPOINT_POLICY).map((ep) => <option key={ep} value={ep}>{ep}</option>)}
            </select>
          </div>
          <div className={`font-medium ${rbacAllowed ? "text-emerald-500" : "text-destructive"}`}>
            {rbacAllowed ? "ALLOWED" : "DENIED"} — requires {requiredRole} or higher (tested: {testRole})
          </div>
        </div>
      )}
    </div>
  );
}
