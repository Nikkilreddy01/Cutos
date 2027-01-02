"use client";

import { useEffect, useState, useCallback } from "react";
import { Shield, Search, FlaskConical, CheckCircle2, XCircle } from "lucide-react";

interface RuleItem {
  id: string;
  title: string;
  severity: string;
  category: string;
  source: "local" | "community";
  author?: string;
  license?: string;
  techniques: string[];
  enabled: boolean;
  overridden: boolean;
  exceptions: string[];
}

interface TestMatch {
  id: string;
  title: string;
  severity: string;
  source: string;
  matchedTerms: string[];
}

const SAMPLE_EVENT = JSON.stringify(
  {
    hostname: "win-dc01",
    source_ip: "198.51.100.12",
    message: "Failed password for root from 198.51.100.12 port 22 ssh2",
  },
  null,
  2,
);

export default function RulesPage() {
  const [tab, setTab] = useState<"rules" | "sandbox">("rules");
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [digest, setDigest] = useState("");
  const [query, setQuery] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const [sampleJson, setSampleJson] = useState(SAMPLE_EVENT);
  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [matches, setMatches] = useState<TestMatch[] | null>(null);
  const [sandboxError, setSandboxError] = useState("");

  const loadRules = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams();
      if (query.trim()) params.set("q", query.trim());
      if (sourceFilter !== "all") params.set("source", sourceFilter);
      const resp = await fetch(`/api/rules?${params.toString()}`, { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      setRules(data.rules || []);
      setDigest(data.ruleset_digest || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load rules");
    } finally {
      setLoading(false);
    }
  }, [query, sourceFilter]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const toggleRule = async (rule: RuleItem) => {
    setError("");
    const resp = await fetch("/api/rules", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: rule.id, enabled: !rule.enabled }),
    });
    if (!resp.ok) {
      setError(`Override failed (HTTP ${resp.status})`);
      return;
    }
    await loadRules();
  };

  const runSandbox = async () => {
    setSandboxError("");
    setMatches(null);
    try {
      const parsed = JSON.parse(sampleJson);
      const resp = await fetch("/api/rules/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event: parsed, include_disabled: includeDisabled }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
      setMatches(data.matches || []);
    } catch (err) {
      setSandboxError(err instanceof Error ? err.message : "Test failed");
    }
  };

  return (
    <div className="space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <Shield className="h-5 w-5 text-primary" /> Detection Rules & Sandbox
          </h1>
          <p className="text-xs text-muted-foreground">
            Local overrides keep weekly rule-pack updates safe · Active digest:{" "}
            <code className="text-primary">{digest ? digest.slice(0, 12) : "—"}</code>
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setTab("rules")}
            className={`rounded-md px-3 py-1.5 text-sm ${tab === "rules" ? "bg-primary text-primary-foreground" : "border border-border text-muted-foreground"}`}
          >
            Rules ({rules.length})
          </button>
          <button
            onClick={() => setTab("sandbox")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm ${tab === "sandbox" ? "bg-primary text-primary-foreground" : "border border-border text-muted-foreground"}`}
          >
            <FlaskConical className="h-4 w-4" /> Test Sandbox
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </div>
      )}

      {tab === "rules" ? (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search rule ID, title, technique..."
                className="w-full rounded-md border border-border bg-background pl-8 pr-3 py-2 text-sm"
              />
            </div>
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            >
              <option value="all">All sources</option>
              <option value="local">Local rules</option>
              <option value="community">SigmaHQ pack</option>
            </select>
          </div>

          {loading ? (
            <div className="text-sm text-muted-foreground">Loading rules…</div>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-card/60 text-xs uppercase text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Rule</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2">ATT&CK</th>
                    <th className="px-3 py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {rules.map((r) => (
                    <tr key={r.id} className="hover:bg-muted/30">
                      <td className="px-3 py-2">
                        {r.enabled ? (
                          <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                        ) : (
                          <XCircle className="h-4 w-4 text-muted-foreground" />
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <div className="font-medium">{r.title}</div>
                        <div className="text-xs text-muted-foreground">
                          {r.id}
                          {r.overridden ? " · local override" : ""}
                          {r.license ? ` · ${r.license}` : ""}
                        </div>
                      </td>
                      <td className="px-3 py-2 capitalize">{r.severity}</td>
                      <td className="px-3 py-2">{r.source}</td>
                      <td className="px-3 py-2 text-xs">{r.techniques.join(", ") || "—"}</td>
                      <td className="px-3 py-2">
                        <button
                          onClick={() => toggleRule(r)}
                          className="rounded border border-border px-2 py-1 text-xs hover:bg-muted"
                        >
                          {r.enabled ? "Disable" : "Enable"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <textarea
            value={sampleJson}
            onChange={(e) => setSampleJson(e.target.value)}
            rows={10}
            className="w-full rounded-md border border-border bg-background p-3 font-mono text-xs"
          />
          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 text-sm text-muted-foreground">
              <input
                type="checkbox"
                checked={includeDisabled}
                onChange={(e) => setIncludeDisabled(e.target.checked)}
              />
              Include disabled / community rules
            </label>
            <button
              onClick={runSandbox}
              className="rounded-md bg-primary px-4 py-1.5 text-sm font-medium text-primary-foreground"
            >
              Run Log Test
            </button>
          </div>
          {sandboxError && <div className="text-sm text-destructive">{sandboxError}</div>}
          {matches !== null && (
            <div className="rounded-lg border border-border p-4 text-sm">
              <div className="mb-2 font-medium">{matches.length} matching rule(s)</div>
              {matches.length === 0 ? (
                <div className="text-muted-foreground">No rules matched this sample event.</div>
              ) : (
                <ul className="space-y-2">
                  {matches.map((m) => (
                    <li key={m.id} className="rounded border border-border p-2">
                      <div className="font-medium">
                        {m.title} <span className="text-xs text-muted-foreground">({m.severity})</span>
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {m.id} · matched: {m.matchedTerms.join(", ")}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
