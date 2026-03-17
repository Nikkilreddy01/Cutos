"use client";

import React, { useMemo } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  TrendingUp,
  Cpu,
  Loader2,
} from "lucide-react";

import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";

import { usePolling } from "@/hooks/use-polling";
import { formatNumber, formatRate, timeAgo } from "@/lib/utils";
import type { DashboardMetrics, Investigation } from "@/lib/types";

/* ── Severity label & color helpers ── */
const SEVERITY_MAP: Record<number, { name: string; color: string }> = {
  0: { name: "Info", color: "#059669" },
  1: { name: "Low", color: "#059669" },
  2: { name: "Warning", color: "#d97706" },
  3: { name: "High", color: "#ea580c" },
  4: { name: "Critical", color: "#be123c" },
};

function formatMTTR(seconds: number): string {
  if (!seconds || seconds <= 0) return "—";
  if (seconds < 60) return `${Math.round(seconds)}s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
}

function formatTimeLabel(timeStr: string): string {
  try {
    const d = new Date(timeStr.includes("Z") || timeStr.includes("+") ? timeStr : timeStr + "Z");
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {
    return timeStr;
  }
}

export default function DashboardPage() {
  const router = useRouter();

  const { data: metrics, loading: metricsLoading } = usePolling<DashboardMetrics>(
    "/api/metrics",
    5000
  );

  const { data: invData, loading: invLoading } = usePolling<{ investigations: Investigation[] }>(
    "/api/ai/investigations/list",
    15000
  );

  /* ── Derived data ── */
  const severityData = useMemo(() => {
    if (!metrics?.severityDistribution?.length) return [];
    return metrics.severityDistribution.map((d) => ({
      name: SEVERITY_MAP[d.severity]?.name ?? `Sev ${d.severity}`,
      count: d.count,
      color: SEVERITY_MAP[d.severity]?.color ?? "#64748b",
    }));
  }, [metrics?.severityDistribution]);

  const severityTotal = useMemo(
    () => severityData.reduce((s, d) => s + d.count, 0),
    [severityData]
  );

  const timelineData = useMemo(() => {
    if (!metrics?.eventsTimeline?.length) return [];
    return metrics.eventsTimeline.map((d) => ({
      time: formatTimeLabel(d.time),
      events: d.count,
    }));
  }, [metrics?.eventsTimeline]);

  const investigations = invData?.investigations ?? [];
  const recentInvestigations = investigations.slice(0, 4);

  const criticalAlerts = metrics?.criticalAlertCount ?? 0;
  const riskTrendPct = metrics?.riskTrend ?? 0;
  const alertTrendPct =
    metrics?.prevActiveAlerts && metrics.prevActiveAlerts > 0
      ? Math.round(((metrics.activeAlerts - metrics.prevActiveAlerts) / metrics.prevActiveAlerts) * 100)
      : 0;

  /* ── Loading skeleton ── */
  if (metricsLoading && !metrics) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="flex flex-col items-center gap-3 text-muted-foreground">
          <Loader2 className="w-8 h-8 animate-spin" />
          <p className="text-sm font-medium">Loading dashboard…</p>
        </div>
      </div>
    );
  }

  return (
    <>
      <style dangerouslySetInnerHTML={{
        __html: `
        .ambient-glow { 
            position: fixed; top: 0; left: 0; width: 100%; height: 100%; pointer-events: none; z-index: -1;
            background: hsl(var(--background));
        }
        .bg-gradient-vibrant { background: #059669; }
        .bg-gradient-indigo { background: linear-gradient(135deg, #1e293b 0%, #334155 100%); }
        .heatmap-cell { transition: all 0.2s ease; }
        .heatmap-cell:hover { transform: translateY(-1px); border-color: #94a3b8; }
      `}} />

      <div className="ambient-glow"></div>
      <div className="min-h-screen flex flex-col font-display bg-background text-foreground -mx-4 lg:-mx-6 -mt-4 lg:-mt-6">

        <main className="flex-1 space-y-6 p-5">
          {/* HEADER SECTION */}
          <section className="bg-card border border-border rounded-xl shadow-sm overflow-hidden">
            <div className="grid grid-cols-12">
              {/* Global Ingestion */}
              <div className="col-span-12 lg:col-span-4 p-6 border-b lg:border-b-0 lg:border-r border-border flex flex-col justify-between">
                <div>
                  <p className="text-[10px] font-black text-primary uppercase tracking-[0.1em] mb-1">Global Ingestion</p>
                  <p className="text-xs text-muted-foreground mb-6">Total Events Ingested</p>
                  <div className="flex items-baseline gap-2 mb-2">
                    <h2 className="text-5xl font-black text-emerald-600 tracking-tight">
                      {formatNumber(metrics?.totalEvents ?? 0)}
                    </h2>
                  </div>
                  <div className="flex items-center gap-1 text-primary text-sm font-bold">
                    <TrendingUp className="w-4 h-4" /> Live
                  </div>
                </div>
              </div>
              {/* Incident Response */}
              <div className="col-span-12 md:col-span-6 lg:col-span-3 p-6 border-b lg:border-b-0 lg:border-r border-border flex flex-col">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-6">Incident Response</p>
                <div className="flex items-center gap-4 mb-2">
                  <span className="text-4xl font-black text-foreground tracking-tight">
                    {formatNumber(metrics?.activeAlerts ?? 0)}
                  </span>
                  {criticalAlerts > 0 && (
                    <span className="text-xs font-black text-red-500 uppercase tracking-wider">
                      {criticalAlerts} Critical
                    </span>
                  )}
                </div>
                <p className="text-xs text-muted-foreground mt-auto">Active alerts requiring triage</p>
              </div>
              {/* Risk Assessment */}
              <div className="col-span-12 md:col-span-6 lg:col-span-3 p-6 border-b lg:border-b-0 lg:border-r border-border flex flex-col">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-6">Risk Assessment</p>
                <div className="flex items-center gap-4 mb-2">
                  <span className="text-4xl font-black text-foreground tracking-tight">
                    {metrics?.riskScore ?? 0}
                  </span>
                  {riskTrendPct !== 0 && (
                    <span className={`text-xs font-black uppercase tracking-wider ${riskTrendPct < 0 ? "text-emerald-500" : "text-red-400"}`}>
                      {riskTrendPct < 0 ? "" : "+"}{riskTrendPct}%{" "}
                      {riskTrendPct < 0 ? "Improvement" : "Increase"}
                    </span>
                  )}
                </div>
                <p className="text-xs text-muted-foreground mt-auto">Overall infrastructure risk score</p>
              </div>
              {/* Evidence Chain */}
              <div className="col-span-12 md:col-span-6 lg:col-span-2 p-6 bg-muted/30 border-b lg:border-b-0 border-border flex flex-col">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-6">Evidence Chain</p>
                <div className="flex items-center gap-4 mb-2">
                  <span className="text-4xl font-black text-primary tracking-tight">
                    {formatNumber(metrics?.evidenceAnchored ?? 0)}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground mt-auto">
                  {metrics?.evidenceBatches ?? 0} batches anchored
                </p>
              </div>
            </div>
            {/* Bottom Stats Row */}
            <div className="grid grid-cols-2 lg:grid-cols-4 border-t border-border">
              <div className="p-6 border-r border-border">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-2">Ingest Rate</p>
                <p className="text-3xl font-black text-foreground tracking-tight">
                  {formatRate(metrics?.ingestRate ?? 0)}
                </p>
              </div>
              <div className="p-6 border-r border-border">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-2">MTTR</p>
                <div className="flex items-baseline gap-2">
                  <p className="text-3xl font-black text-foreground tracking-tight">
                    {formatMTTR(metrics?.mttr ?? 0)}
                  </p>
                </div>
              </div>
              <div className="p-6 border-r border-border">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-2">SLA Uptime</p>
                <div className="flex items-baseline gap-2">
                  <p className="text-3xl font-black text-foreground tracking-tight">
                    {metrics?.uptime && metrics.uptime !== "—" ? `${metrics.uptime}%` : "—"}
                  </p>
                </div>
              </div>
              <div className="p-6">
                <p className="text-[10px] font-black text-muted-foreground uppercase tracking-[0.1em] mb-2">Alert Trend</p>
                <div className="flex items-baseline gap-2">
                  <p className="text-3xl font-black text-foreground tracking-tight">
                    {alertTrendPct > 0 ? "+" : ""}{alertTrendPct}%
                  </p>
                  <p className="text-[10px] font-bold text-muted-foreground">vs prior period</p>
                </div>
              </div>
            </div>
          </section>

          {/* MIDDLE SECTION */}
          <section className="grid grid-cols-12 gap-4">
            {/* Event Volume Timeline */}
            <div className="col-span-12 lg:col-span-8 bg-card border border-border rounded-xl shadow-sm p-5 flex flex-col">
              <div className="flex justify-between items-center mb-6">
                <h3 className="font-bold text-foreground">Event Volume Timeline</h3>
                <div className="flex gap-2">
                  <span className="px-3 py-1 text-xs font-semibold bg-primary text-white rounded">Live</span>
                </div>
              </div>
              <div className="flex-1 min-h-[16rem] w-full bg-muted/30 rounded-lg p-4 relative">
                {timelineData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={timelineData} margin={{ top: 5, right: 5, bottom: 5, left: -20 }}>
                      <defs>
                        <linearGradient id="colorNetwork" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="hsl(var(--border))" />
                      <XAxis dataKey="time" axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} dy={10} />
                      <YAxis axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} />
                      <RechartsTooltip
                        contentStyle={{ borderRadius: '8px', border: 'none', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)', background: 'hsl(var(--card))' }}
                        labelStyle={{ color: 'hsl(var(--muted-foreground))', marginBottom: '4px' }}
                      />
                      <Area type="monotone" dataKey="events" name="Events" stroke="#3b82f6" strokeWidth={2} fillOpacity={1} fill="url(#colorNetwork)" />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
                    No timeline data available
                  </div>
                )}
                <div className="absolute left-6 top-6 space-y-2 pointer-events-none">
                  <div className="flex items-center gap-2 text-[10px] font-bold text-muted-foreground">
                    <span className="w-2 h-2 rounded-full bg-blue-500"></span> EVENTS TIMELINE
                  </div>
                </div>
              </div>
            </div>

            {/* Alert Severity Breakdown */}
            <div className="col-span-12 lg:col-span-4 bg-card border border-border rounded-xl shadow-sm p-5 flex flex-col">
              <h3 className="font-bold text-foreground mb-6">Alert Severity Breakdown</h3>
              <div className="flex flex-col flex-1">
                {severityData.length > 0 ? (
                  <>
                    <div className="w-full flex-1 min-h-[12rem] mb-6">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={severityData} margin={{ top: 5, right: 5, bottom: 5, left: -20 }}>
                          <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="hsl(var(--border))" />
                          <XAxis dataKey="name" axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} dy={10} />
                          <YAxis axisLine={false} tickLine={false} tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} />
                          <RechartsTooltip
                            cursor={{ fill: 'hsl(var(--muted))' }}
                            contentStyle={{ borderRadius: '8px', border: 'none', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)' }}
                          />
                          <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={40}>
                            {severityData.map((entry, index) => (
                              <Cell key={`cell-${index}`} fill={entry.color} />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="w-full space-y-3 mt-auto">
                      {severityData.map((entry) => (
                        <div key={entry.name} className="flex justify-between items-center text-xs">
                          <div className="flex items-center gap-2 font-semibold text-muted-foreground">
                            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }}></span>
                            {entry.name}
                          </div>
                          <span className="font-bold">
                            {severityTotal > 0 ? Math.round((entry.count / severityTotal) * 100) : 0}%
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                ) : (
                  <div className="flex items-center justify-center flex-1 text-sm text-muted-foreground">
                    No severity data available
                  </div>
                )}
              </div>
            </div>

            {/* MITRE ATT&CK Heatmap */}
            <div className="col-span-12 bg-card border border-border rounded-xl shadow-sm p-5">
              <h3 className="font-bold text-foreground mb-6">MITRE ATT&CK Coverage</h3>
              {metrics?.mitreTacticHeatmap && metrics.mitreTacticHeatmap.length > 0 ? (
                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5 gap-4">
                  {metrics.mitreTacticHeatmap.map((tactic) => {
                    const intensity =
                      tactic.alerts > 100 ? "bg-rose-50 dark:bg-rose-950/30 border-rose-400 text-rose-900 dark:text-rose-300" :
                      tactic.alerts > 50 ? "bg-amber-50 dark:bg-amber-950/30 border-amber-400 text-amber-900 dark:text-amber-300" :
                      tactic.alerts > 10 ? "bg-blue-50 dark:bg-blue-950/30 border-blue-300 text-blue-900 dark:text-blue-300" :
                      "bg-muted/30 border-border text-muted-foreground";
                    return (
                      <div key={tactic.tactic} className="space-y-2">
                        <p className="text-[10px] font-black text-muted-foreground uppercase mb-2 truncate" title={tactic.tactic}>
                          {tactic.tactic}
                        </p>
                        <div className={`heatmap-cell h-16 border-l-4 flex flex-col justify-center px-3 rounded ${intensity}`}>
                          <span className="text-[10px] font-bold">{tactic.techniques} techniques</span>
                          <span className="text-[10px] font-bold opacity-70">{formatNumber(tactic.alerts)} alerts</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="text-sm text-muted-foreground text-center py-8">
                  No MITRE ATT&CK data available yet — alerts will populate this heatmap
                </div>
              )}

              {/* Top Techniques */}
              {metrics?.mitreTopTechniques && metrics.mitreTopTechniques.length > 0 && (
                <div className="mt-6 pt-4 border-t border-border/50">
                  <p className="text-[10px] font-black text-muted-foreground uppercase mb-3">Top Techniques</p>
                  <div className="flex flex-wrap gap-2">
                    {metrics.mitreTopTechniques.slice(0, 8).map((t) => (
                      <span key={t.technique} className="px-2 py-1 text-[10px] font-bold bg-muted text-foreground rounded">
                        {t.technique} ({t.count})
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Risky Entities */}
            <div className="col-span-12 lg:col-span-6 bg-card border border-border rounded-xl shadow-sm p-5">
              <h3 className="font-bold text-foreground mb-6">Risky Entities</h3>
              <div className="space-y-4">
                {metrics?.riskyEntities && metrics.riskyEntities.length > 0 ? (
                  metrics.riskyEntities.slice(0, 5).map((entity, i) => (
                    <div key={`${entity.entity}-${i}`} className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                      <div className="flex items-center gap-3">
                        <div className="w-10 h-10 rounded-full bg-muted flex items-center justify-center text-muted-foreground">
                          <span className="text-xs font-bold">
                            {entity.type === "user" ? "U" : entity.type === "host" ? "H" : "IP"}
                          </span>
                        </div>
                        <div>
                          <p className="text-sm font-bold text-foreground">{entity.entity}</p>
                          <p className="text-[10px] text-muted-foreground">{entity.alertCount} alerts · {entity.type}</p>
                        </div>
                      </div>
                      <div className="text-right">
                        <span className={`font-black ${entity.riskScore >= 80 ? "text-red-500" : entity.riskScore >= 50 ? "text-amber-500" : "text-muted-foreground"}`}>
                          {entity.riskScore}
                        </span>
                        <p className="text-[10px] text-muted-foreground uppercase font-bold">Risk Score</p>
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="text-sm text-muted-foreground text-center py-6">
                    No risky entities detected
                  </div>
                )}
              </div>
            </div>

            {/* Top Log Sources */}
            <div className="col-span-12 lg:col-span-6 bg-card border border-border rounded-xl shadow-sm p-5">
              <h3 className="font-bold text-foreground mb-6">Top Log Sources</h3>
              <div className="space-y-5">
                {metrics?.topSources && metrics.topSources.length > 0 ? (
                  metrics.topSources.slice(0, 5).map((src) => {
                    const maxCount = metrics.topSources![0].count;
                    const pct = maxCount > 0 ? Math.round((src.count / maxCount) * 100) : 0;
                    return (
                      <div key={src.source} className="space-y-1">
                        <div className="flex justify-between text-xs font-bold mb-1">
                          <span className="text-muted-foreground">{src.source}</span>
                          <span className="text-foreground">{formatNumber(src.count)} events</span>
                        </div>
                        <div className="h-2 bg-muted rounded-full overflow-hidden">
                          <div
                            className="h-full bg-primary rounded-full transition-all duration-1000"
                            style={{ width: `${pct}%` }}
                          ></div>
                        </div>
                      </div>
                    );
                  })
                ) : (
                  <div className="text-sm text-muted-foreground text-center py-6">
                    No log source data available
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* BOTTOM SECTION */}
          <section className="grid grid-cols-12 gap-4">
            {/* Recent Investigations Table */}
            <div className="col-span-12 lg:col-span-9 bg-card border border-border rounded-xl shadow-sm overflow-hidden p-5">
              <div className="p-6 border-b border-border/50 flex justify-between items-center -mx-5 -mt-5 mb-5">
                <h3 className="font-bold text-foreground">Recent Investigations</h3>
                <Link href="/investigations" className="text-xs font-bold text-primary hover:underline">
                  View All Investigations
                </Link>
              </div>
              {recentInvestigations.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="bg-muted/30 text-[10px] font-black text-muted-foreground uppercase">
                      <tr>
                        <th className="px-6 py-4 rounded-tl-lg">ID</th>
                        <th className="px-6 py-4">Alert Name</th>
                        <th className="px-6 py-4">Status</th>
                        <th className="px-6 py-4">Priority</th>
                        <th className="px-6 py-4">Assignee</th>
                        <th className="px-6 py-4 rounded-tr-lg">Time</th>
                      </tr>
                    </thead>
                    <tbody className="text-xs divide-y divide-border/50">
                      {recentInvestigations.map((inv) => {
                        const statusStyle =
                          inv.status === "Open" || inv.status === "In Progress"
                            ? "bg-amber-50 text-amber-700 border-amber-200"
                            : inv.status === "Closed"
                            ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                            : "bg-muted/30 text-muted-foreground border-border";
                        const sevColor =
                          inv.severity >= 4 ? "text-red-500" :
                          inv.severity >= 3 ? "text-amber-500" :
                          inv.severity >= 2 ? "text-amber-400" :
                          "text-muted-foreground";
                        const sevDot =
                          inv.severity >= 4 ? "bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.6)]" :
                          inv.severity >= 3 ? "bg-amber-500" :
                          "bg-muted-foreground/40";
                        const sevLabel =
                          inv.severity >= 4 ? "Critical" :
                          inv.severity >= 3 ? "High" :
                          inv.severity >= 2 ? "Med" :
                          "Low";
                        return (
                          <tr
                            key={inv.id}
                            onClick={() => router.push(`/investigations/${inv.id}`)}
                            className="hover:bg-muted/50 transition-colors cursor-pointer"
                          >
                            <td className="px-6 py-4 font-mono text-muted-foreground">{inv.id}</td>
                            <td className="px-6 py-4 font-bold text-foreground">{inv.title}</td>
                            <td className="px-6 py-4">
                              <span className={`px-2 py-1 rounded-sm font-bold border ${statusStyle}`}>
                                {inv.status}
                              </span>
                            </td>
                            <td className="px-6 py-4">
                              <span className={`flex items-center gap-1 font-bold ${sevColor}`}>
                                <span className={`w-2 h-2 rounded-full ${sevDot}`}></span> {sevLabel}
                              </span>
                            </td>
                            <td className="px-6 py-4">{inv.assignee || "Unassigned"}</td>
                            <td className="px-6 py-4 text-muted-foreground">{timeAgo(inv.created)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="text-sm text-muted-foreground text-center py-8">
                  {invLoading ? "Loading investigations…" : "No investigations found"}
                </div>
              )}
            </div>

            {/* Pipeline Stats */}
            <div className="col-span-12 lg:col-span-3 space-y-6">
              <div className="bg-card border border-border rounded-xl shadow-xl bg-gradient-indigo text-white border-none p-5">
                <div className="flex items-center gap-2 mb-4 text-emerald-400">
                  <Cpu className="w-4 h-4" />
                  <h3 className="font-bold text-sm tracking-tight text-white">Data Pipeline</h3>
                </div>
                <div className="space-y-4">
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-muted-foreground">Total Events</span>
                    <span className="text-lg font-bold">{formatNumber(metrics?.totalEvents ?? 0)}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-muted-foreground">Active Alerts</span>
                    <span className="text-lg font-bold">{formatNumber(metrics?.activeAlerts ?? 0)}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-muted-foreground">Evidence Batches</span>
                    <span className="text-sm font-bold text-emerald-400">{metrics?.evidenceBatches ?? 0}</span>
                  </div>
                  {metrics?.tableCounts && Object.keys(metrics.tableCounts).length > 0 && (
                    <div className="pt-4 border-t border-white/10">
                      <div className="flex justify-between text-[10px] uppercase font-bold text-muted-foreground mb-2">
                        <span>Table Breakdown</span>
                      </div>
                      {Object.entries(metrics.tableCounts).map(([table, cnt]) => (
                        <div key={table} className="flex justify-between text-[10px] text-muted-foreground mb-1">
                          <span>{table.replace(/_/g, " ")}</span>
                          <span className="font-bold text-white">{formatNumber(cnt)}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-card border border-border rounded-xl shadow-sm p-5">
                <h3 className="text-xs font-black text-muted-foreground uppercase mb-4">Pipeline Status</h3>
                <div className="space-y-3">
                  <div className="flex items-center gap-3">
                    <span className={`w-2 h-2 rounded-full ${(metrics?.ingestRate ?? 0) > 0 ? "bg-primary shadow-[0_0_8px_#059669]" : "bg-muted-foreground/30"}`}></span>
                    <span className="text-xs font-bold text-foreground">Data Ingestion</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className={`w-2 h-2 rounded-full ${(metrics?.totalEvents ?? 0) > 0 ? "bg-primary shadow-[0_0_8px_#059669]" : "bg-muted-foreground/30"}`}></span>
                    <span className="text-xs font-bold text-foreground">ClickHouse Storage</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className={`w-2 h-2 rounded-full ${(metrics?.activeAlerts ?? 0) >= 0 ? "bg-primary shadow-[0_0_8px_#059669]" : "bg-muted-foreground/30"}`}></span>
                    <span className="text-xs font-bold text-foreground">AI Triage Engine</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className={`w-2 h-2 rounded-full ${(metrics?.evidenceBatches ?? 0) > 0 ? "bg-primary shadow-[0_0_8px_#059669]" : "bg-amber-500 shadow-[0_0_8px_#f59e0b]"}`}></span>
                    <span className="text-xs font-bold text-foreground">Evidence Anchoring</span>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </main>
      </div>
    </>
  );
}
