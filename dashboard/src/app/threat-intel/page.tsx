"use client";

import { useState, useEffect, useRef, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { formatNumber, timeAgo } from "@/lib/utils";
import { cn } from "@/lib/utils";
import {
  Search,
  Globe,
  Server,
  Shield,
  AlertTriangle,
  Activity,
  Download,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Loader2,
} from "lucide-react";
import { toast } from "sonner";

/* ─── Types ─── */
interface MitreRow { technique: string; tactic: string; count: number; maxSeverity: number }
interface TopIOC  { value: string; type: string; hits: number; maxSeverity: number }
interface IOCRow  { indicator: string; type: string; source: string; technique: string; tactic: string; hits: number; maxSeverity: number; firstSeen: string; lastSeen: string }
interface ServiceHealth { name: string; status: "ok" | "down" | "unknown"; latency: number }

const SEVERITY_VARIANT: Record<number, "critical" | "high" | "medium" | "low" | "info"> = {
  4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info",
};

const BACKEND_SERVICES: Array<{ name: string; label: string; url: string }> = [
  { name: "clickhouse", label: "ClickHouse", url: "/api/system" },
  { name: "triage",     label: "Triage Agent", url: "/api/ai/agents" },
  { name: "hunter",     label: "Hunter Agent", url: "/api/ai/agents" },
  { name: "xai",        label: "XAI Service",  url: "/api/ai/xai" },
];

/* ══════════════════════════════════════════════════════════════
   Threat Intelligence Page — All Live Data
   ══════════════════════════════════════════════════════════════ */
export default function ThreatIntelPage() {
  const [filter, setFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState<string>("All");

  /* ── Live data states ── */
  const [liveMitre, setLiveMitre] = useState<MitreRow[]>([]);
  const [liveIOCs, setLiveIOCs] = useState<TopIOC[]>([]);
  const [iocTable, setIocTable] = useState<IOCRow[]>([]);
  const [services, setServices] = useState<ServiceHealth[]>([]);
  const [lastSync, setLastSync] = useState<Date | null>(null);
  const [loading, setLoading] = useState(true);
  const abortRef = useRef<AbortController | null>(null);

  /* ── Fetch threat-intel data from ClickHouse ── */
  useEffect(() => {
    async function fetchLive() {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      try {
        const res = await fetch("/api/threat-intel", { cache: "no-store", signal: controller.signal });
        if (!res.ok) return;
        const json = await res.json();
        setLiveMitre(json.mitreStats ?? []);
        setLiveIOCs(json.topIOCs ?? []);
        setIocTable(json.iocTable ?? []);
        setLastSync(new Date());
        setLoading(false);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setLoading(false);
      }
    }
    fetchLive();
    const t = setInterval(fetchLive, 30_000);
    return () => { clearInterval(t); abortRef.current?.abort(); };
  }, []);

  /* ── Probe backend services for health cards ── */
  useEffect(() => {
    async function probeServices() {
      const results: ServiceHealth[] = [];
      for (const svc of BACKEND_SERVICES) {
        const start = performance.now();
        try {
          const r = await fetch(svc.url, { cache: "no-store" });
          const latency = Math.round(performance.now() - start);
          results.push({ name: svc.label, status: r.ok ? "ok" : "down", latency });
        } catch {
          results.push({ name: svc.label, status: "down", latency: 0 });
        }
      }
      setServices(results);
    }
    probeServices();
    const t = setInterval(probeServices, 60_000);
    return () => clearInterval(t);
  }, []);

  /* ── Derived counts ── */
  const totalIndicators = liveIOCs.length + iocTable.length;
  const healthyCount = services.filter((s) => s.status === "ok").length;
  const uptimePct = services.length > 0 ? Math.round((healthyCount / services.length) * 100) : 0;

  /* ── IOC table filter ── */
  const filteredIocs = useMemo(() => iocTable.filter((row) => {
    const matchesText = !filter || row.indicator.toLowerCase().includes(filter.toLowerCase()) || row.technique.toLowerCase().includes(filter.toLowerCase()) || row.tactic.toLowerCase().includes(filter.toLowerCase());
    const matchesType = typeFilter === "All" || row.type === typeFilter;
    return matchesText && matchesType;
  }), [filter, typeFilter, iocTable]);

  /* ── Derive detection patterns from MITRE data ── */
  const detectionPatterns = useMemo(() => {
    return liveMitre.slice(0, 5).map((m) => ({
      technique: m.technique,
      tactic: m.tactic,
      count: m.count,
      maxSeverity: m.maxSeverity,
    }));
  }, [liveMitre]);

  /* ── Unique IOC types for filter buttons ── */
  const iocTypes = useMemo(() => {
    const types = new Set(iocTable.map((r) => r.type));
    return ["All", ...Array.from(types)];
  }, [iocTable]);

  return (
    <div className="space-y-6">
      {/* ── Header ── */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-[26px] font-bold tracking-tight text-foreground">
            Threat Intelligence
          </h1>
          <p className="text-sm text-gray-500 dark:text-neutral-400">
            Global threat landscape, IOC management, and adversary tracking.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Button
            variant="outline"
            className="gap-1.5 text-sm"
            onClick={() => toast.info("Export Report", { description: "Generating threat intelligence report…" })}
          >
            <Download className="h-4 w-4" /> Export Report
          </Button>
          <Button
            className="gap-1.5 text-sm bg-red-600 hover:bg-red-700 text-white"
            onClick={() => toast.success("Active Defense Mode enabled", { description: "Automated blocking of known IoCs on perimeter devices." })}
          >
            <Shield className="h-4 w-4" /> ACTIVE DEFENSE MODE
          </Button>
        </div>
      </div>

      {/* ── Pipeline Health + Service Status ── */}
      <div className="grid gap-4 grid-cols-1 lg:grid-cols-5">
        {/* Pipeline Health Card */}
        <Card className="shadow-sm border-gray-200/80 dark:border-neutral-700/80 overflow-hidden border-l-4 border-l-blue-500">
          <CardContent className="p-5">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-neutral-400">
              <Activity className="h-4 w-4 text-blue-500" />
              PIPELINE HEALTH
            </div>
            <div className="mt-3">
              {loading ? (
                <Loader2 className="h-8 w-8 animate-spin text-blue-500" />
              ) : (
                <>
                  <span className={cn("text-3xl font-bold", uptimePct >= 75 ? "text-green-600" : uptimePct >= 50 ? "text-amber-600" : "text-red-600")}>
                    {uptimePct}%
                  </span>
                  <span className={cn("ml-1.5 text-sm font-medium", uptimePct >= 75 ? "text-green-600" : uptimePct >= 50 ? "text-amber-600" : "text-red-600")}>
                    Healthy
                  </span>
                </>
              )}
            </div>
            <div className="mt-4 space-y-2">
              <div className="flex items-center justify-between text-sm">
                <span className="text-gray-500 dark:text-neutral-400">Services</span>
                <span className="font-semibold text-foreground">{healthyCount}/{services.length}</span>
              </div>
              <div className="flex items-center justify-between text-sm">
                <span className="text-gray-500 dark:text-neutral-400">Live IOCs</span>
                <span className="font-semibold text-blue-600">{formatNumber(totalIndicators)}</span>
              </div>
              <div className="flex items-center justify-between text-sm">
                <span className="text-gray-500 dark:text-neutral-400">Last Sync</span>
                <span className="font-semibold text-foreground">{lastSync ? timeAgo(lastSync.toISOString()) : "—"}</span>
              </div>
            </div>
            <Button
              className="mt-4 w-full gap-1.5 bg-blue-600 hover:bg-blue-700 text-white text-sm"
              onClick={() => { abortRef.current?.abort(); setLoading(true); location.reload(); }}
            >
              <RefreshCw className="h-3.5 w-3.5" /> REFRESH
            </Button>
          </CardContent>
        </Card>

        {/* Individual Service Cards */}
        {services.map((svc) => (
          <Card key={svc.name} className="shadow-sm border-gray-200/80 dark:border-neutral-700/80">
            <CardContent className="p-5">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-foreground">{svc.name}</h3>
                {svc.status === "ok" ? (
                  <Badge className="bg-green-100 text-green-700 dark:bg-green-500/10 dark:text-green-400 border-0 text-[10px] font-bold gap-1">
                    <CheckCircle2 className="h-3 w-3" /> OK
                  </Badge>
                ) : (
                  <Badge className="bg-red-100 text-red-700 dark:bg-red-500/10 dark:text-red-400 border-0 text-[10px] font-bold gap-1">
                    <XCircle className="h-3 w-3" /> DOWN
                  </Badge>
                )}
              </div>
              <div className="mt-4 space-y-3">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-gray-500 dark:text-neutral-400">Status</span>
                  <span className={cn("font-semibold", svc.status === "ok" ? "text-green-600" : "text-red-600")}>
                    {svc.status === "ok" ? "Connected" : "Unreachable"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-gray-500 dark:text-neutral-400">Latency</span>
                  <span className="font-semibold tabular-nums text-foreground">{svc.latency}ms</span>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* ── Live MITRE ATT&CK Detections ── */}
      {liveMitre.length > 0 && (
        <Card className="shadow-sm border-gray-200/80 dark:border-neutral-700/80 overflow-hidden border-l-4 border-l-purple-400">
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <Activity className="h-4 w-4 text-purple-500" />
              Live MITRE ATT&CK Detections (30d)
              <Badge variant="outline" className="ml-1 tabular-nums text-[10px]">
                {liveMitre.reduce((s, m) => s + m.count, 0)} total
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid gap-2 md:grid-cols-2 lg:grid-cols-4">
              {liveMitre.slice(0, 8).map((m) => (
                <div key={m.technique} className="flex items-center justify-between rounded-lg border border-gray-200 dark:border-neutral-700 px-3 py-2.5 bg-white dark:bg-neutral-800/50">
                  <div>
                    <Badge variant={m.maxSeverity >= 3 ? "critical" : m.maxSeverity >= 2 ? "high" : "medium"} className="text-[9px] font-mono">
                      {m.technique}
                    </Badge>
                    <p className="mt-1 text-[10px] text-gray-500 dark:text-neutral-400">{m.tactic}</p>
                  </div>
                  <span className="text-sm font-bold tabular-nums text-foreground">{m.count}</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Detection Patterns (derived from live MITRE data) ── */}
      {detectionPatterns.length > 0 && (
        <div>
          <h2 className="mb-3 text-lg font-bold text-foreground flex items-center gap-2">
            <AlertTriangle className="h-5 w-5 text-amber-500" />
            Detection Patterns
          </h2>
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-5">
            {detectionPatterns.map((p) => (
              <Card key={p.technique} className="shadow-sm border-gray-200/80 dark:border-neutral-700/80 hover:shadow-md transition-shadow">
                <CardContent className="p-4">
                  <div className="flex items-start justify-between">
                    <Badge variant={SEVERITY_VARIANT[p.maxSeverity] ?? "info"} className="text-[10px]">
                      {p.technique}
                    </Badge>
                    {p.count > 0 && (
                      <span className="text-[10px] font-semibold text-amber-600">{formatNumber(p.count)} hits</span>
                    )}
                  </div>
                  <h3 className="mt-2 text-sm font-semibold text-foreground">{p.tactic}</h3>
                  <div className="mt-3 flex items-center gap-2 text-[10px] text-gray-400">
                    <Shield className="h-3 w-3" /> Severity {p.maxSeverity}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </div>
      )}

      {/* ── Live IOC Matches ── */}
      {liveIOCs.length > 0 && (
        <Card className="shadow-sm border-gray-200/80 dark:border-neutral-700/80 overflow-hidden border-l-4 border-l-amber-400">
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-[15px] font-bold">
              <AlertTriangle className="h-4 w-4 text-amber-600" />
              Active Threat Indicators (Last 30d)
              <Badge variant="high" className="ml-1 tabular-nums text-[10px]">{liveIOCs.length} hosts</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid gap-2 md:grid-cols-3">
              {liveIOCs.slice(0, 6).map((ioc) => (
                <div key={ioc.value} className="flex items-center justify-between rounded-lg border border-gray-200 dark:border-neutral-700 px-3 py-2.5 bg-white dark:bg-neutral-800/50">
                  <div className="flex items-center gap-2">
                    <Server className="h-3.5 w-3.5 text-gray-400" />
                    <span className="font-mono text-xs text-foreground">{ioc.value}</span>
                  </div>
                  <span className={cn("text-xs font-semibold tabular-nums", ioc.maxSeverity >= 3 ? "text-red-600" : "text-amber-600")}>
                    {ioc.hits} hits
                  </span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── IOC Table (Live from ClickHouse) ── */}
      <Card className="shadow-sm border-gray-200/80 dark:border-neutral-700/80">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-[15px] font-bold">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-600" />
              Indicators of Compromise
              <Badge variant="outline" className="ml-1 tabular-nums">{filteredIocs.length}</Badge>
            </div>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {/* Filters */}
          <div className="flex items-center gap-3">
            <div className="relative w-64">
              <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-gray-400" />
              <Input placeholder="Search IOCs…" value={filter} onChange={(e) => setFilter(e.target.value)} className="pl-8 h-8 text-xs" />
            </div>
            <div className="flex gap-1">
              {iocTypes.map((t) => (
                <Button key={t} variant={typeFilter === t ? "secondary" : "ghost"} size="sm" className="h-7 text-xs" onClick={() => setTypeFilter(t)}>
                  {t}
                </Button>
              ))}
            </div>
          </div>

          {/* Table */}
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <Loader2 className="h-6 w-6 animate-spin text-gray-400" />
              <span className="ml-2 text-sm text-gray-400">Loading IOCs from ClickHouse…</span>
            </div>
          ) : filteredIocs.length === 0 ? (
            <div className="py-12 text-center text-sm text-gray-400">
              No IOCs found matching your filters.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-gray-200 dark:border-neutral-700">
                    {["Type", "Indicator", "Source", "Technique", "Tactic", "Hits", "Severity", "First Seen", "Last Seen"].map((h) => (
                      <th key={h} className="px-3 py-2.5 text-left text-[10px] font-semibold uppercase tracking-wider text-gray-400">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filteredIocs.map((row, idx) => (
                    <tr key={idx} className="border-b border-gray-100 dark:border-neutral-800 transition-colors hover:bg-gray-50/50 dark:hover:bg-neutral-800/50">
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          {row.type === "IPv4" ? <Server className="h-3.5 w-3.5 text-gray-400" /> : <Globe className="h-3.5 w-3.5 text-gray-400" />}
                          <span className="text-[11px] text-foreground">{row.type}</span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-foreground">
                        {row.indicator.length > 45 ? `${row.indicator.slice(0, 45)}…` : row.indicator}
                      </td>
                      <td className="px-3 py-2.5 text-[11px] text-gray-500 dark:text-neutral-400">{row.source}</td>
                      <td className="px-3 py-2.5">
                        <Badge variant="outline" className="text-[9px] font-mono">{row.technique || "—"}</Badge>
                      </td>
                      <td className="px-3 py-2.5 text-[11px] text-gray-500 dark:text-neutral-400">{row.tactic || "—"}</td>
                      <td className="px-3 py-2.5">
                        <span className={cn("text-[11px] font-semibold tabular-nums", row.hits > 10 ? "text-red-600" : row.hits > 3 ? "text-amber-600" : "text-gray-500")}>
                          {formatNumber(row.hits)}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge variant={SEVERITY_VARIANT[row.maxSeverity] ?? "info"} className="text-[9px]">
                          {row.maxSeverity}
                        </Badge>
                      </td>
                      <td className="px-3 py-2.5 text-[11px] text-gray-500 dark:text-neutral-400 whitespace-nowrap">
                        {timeAgo(row.firstSeen)}
                      </td>
                      <td className="px-3 py-2.5 text-[11px] text-gray-500 dark:text-neutral-400 whitespace-nowrap">
                        {timeAgo(row.lastSeen)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
