"use client";

import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { timeAgo, formatNumber } from "@/lib/utils";
import {
  FolderSearch,
  Plus,
  Search,
  Clock,
  User,
  Tag,
  ChevronRight,
  AlertTriangle,
  Loader2,
} from "lucide-react";
import { usePolling } from "@/hooks/use-polling";
import type { Investigation } from "@/lib/types";
import { useState, useMemo } from "react";
import { toast } from "sonner";

interface InvestigationsResponse {
  investigations: Investigation[];
  total: number;
  stats: {
    open_count: number;
    completed_count: number;
    critical_count: number;
    high_count: number;
  };
}

const STATUS_COLORS: Record<string, string> = {
  pending: "bg-blue-500/10 text-blue-600 border-blue-500/20",
  running: "bg-amber-500/10 text-amber-600 border-amber-500/20",
  completed: "bg-emerald-500/10 text-emerald-600 border-emerald-500/20",
  failed: "bg-red-500/10 text-red-600 border-red-500/20",
  timeout: "bg-zinc-500/10 text-zinc-500 border-zinc-500/20",
};

const SEVERITY_VARIANT: Record<string, "critical" | "high" | "medium" | "low" | "info"> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
};

const VERDICT_COLORS: Record<string, string> = {
  true_positive: "text-red-600",
  false_positive: "text-emerald-600",
  inconclusive: "text-amber-600",
};

export default function InvestigationsPage() {
  const [filter, setFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("All");
  const { data, loading, error } = usePolling<InvestigationsResponse>("/api/investigations?limit=200", 15000);

  const cases = data?.investigations ?? [];

  const filtered = useMemo(() => cases.filter((c) => {
    const matchesText =
      !filter ||
      c.investigation_id.toLowerCase().includes(filter.toLowerCase()) ||
      c.hostname?.toLowerCase().includes(filter.toLowerCase()) ||
      c.source_ip?.toLowerCase().includes(filter.toLowerCase()) ||
      c.summary?.toLowerCase().includes(filter.toLowerCase()) ||
      c.finding_type?.toLowerCase().includes(filter.toLowerCase());
    const matchesStatus =
      statusFilter === "All" ||
      (statusFilter === "Open" && (c.hunt_status === "pending" || c.hunt_status === "running")) ||
      (statusFilter === "Completed" && c.hunt_status === "completed") ||
      (statusFilter === "Failed" && (c.hunt_status === "failed" || c.hunt_status === "timeout"));
    return matchesText && matchesStatus;
  }), [cases, filter, statusFilter]);

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[26px] font-bold tracking-tight">Investigations</h1>
          <p className="text-sm text-muted-foreground">
            {data ? (
              <>
                {formatNumber(data.total)} total &middot;{" "}
                <span className="text-blue-500">{data.stats.open_count} open</span> &middot;{" "}
                <span className="text-red-500">{data.stats.critical_count} critical</span>
              </>
            ) : (
              "Loading investigations from ClickHouse…"
            )}
          </p>
        </div>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="flex items-center gap-3 p-3">
          <div className="relative w-64">
            <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search investigations…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="pl-8 h-8 text-xs"
            />
          </div>
          <div className="flex gap-1">
            {["All", "Open", "Completed", "Failed"].map((s) => (
              <Button
                key={s}
                variant={statusFilter === s ? "secondary" : "ghost"}
                size="sm"
                className="h-7 text-xs"
                onClick={() => setStatusFilter(s)}
              >
                {s}
              </Button>
            ))}
          </div>
          <span className="ml-auto text-xs text-muted-foreground tabular-nums">
            {filtered.length} cases
          </span>
        </CardContent>
      </Card>

      {/* Loading / Error */}
      {loading && !data && (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          <span className="ml-2 text-sm text-muted-foreground">Loading investigations…</span>
        </div>
      )}
      {error && !data && (
        <Card className="border-destructive/30">
          <CardContent className="py-8 text-center">
            <AlertTriangle className="mx-auto h-8 w-8 text-destructive mb-2" />
            <p className="text-sm text-destructive">{error}</p>
          </CardContent>
        </Card>
      )}

      {/* Case List */}
      <div className="space-y-2">
        {filtered.map((inv) => (
          <Link key={inv.investigation_id} href={`/investigations/${inv.investigation_id}`}>
            <Card className="transition-colors hover:bg-muted/20 cursor-pointer">
              <CardContent className="flex items-start gap-4 p-4">
                {/* Left: Severity */}
                <div className="mt-0.5">
                  <Badge variant={SEVERITY_VARIANT[inv.severity] ?? "info"}>
                    {inv.severity}
                  </Badge>
                </div>

                {/* Center: Content */}
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-muted-foreground">
                      {inv.investigation_id.slice(0, 8)}…
                    </span>
                    <span
                      className={`inline-flex items-center rounded-sm border px-1.5 py-0.5 text-[10px] font-medium ${
                        STATUS_COLORS[inv.hunt_status] ?? ""
                      }`}
                    >
                      {inv.hunt_status}
                    </span>
                    {inv.verdict && (
                      <span className={`text-[10px] font-semibold ${VERDICT_COLORS[inv.verdict] ?? ""}`}>
                        {inv.verdict.replace("_", " ")}
                      </span>
                    )}
                    {inv.priority && (
                      <Badge variant="outline" className="text-[9px]">{inv.priority}</Badge>
                    )}
                  </div>
                  <h3 className="mt-1 text-sm font-medium">{inv.finding_type}</h3>
                  <p className="mt-1 text-xs text-muted-foreground line-clamp-2">
                    {inv.summary}
                  </p>

                  {/* MITRE Tags */}
                  <div className="mt-2 flex flex-wrap gap-1">
                    {(inv.mitre_techniques ?? []).slice(0, 4).map((tech) => (
                      <span
                        key={tech}
                        className="inline-flex items-center gap-1 rounded-sm bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground"
                      >
                        <Tag className="h-2.5 w-2.5" />
                        {tech}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Right: Meta */}
                <div className="flex shrink-0 flex-col items-end gap-1.5 text-right">
                  <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
                    <User className="h-3 w-3" />
                    {inv.hostname}
                  </div>
                  <div className="flex items-center gap-1 text-[11px] text-muted-foreground">
                    <Clock className="h-3 w-3" />
                    {timeAgo(inv.started_at)}
                  </div>
                  <div className="text-[11px] tabular-nums text-muted-foreground">
                    {inv.source_ip}
                  </div>
                  <div className="text-[11px] tabular-nums text-muted-foreground font-semibold">
                    score: {typeof inv.hunt_confidence === 'number' ? (inv.hunt_confidence * 100).toFixed(0) : inv.hunt_confidence}%
                  </div>
                  <ChevronRight className="mt-1 h-4 w-4 text-muted-foreground" />
                </div>
              </CardContent>
            </Card>
          </Link>
        ))}
      </div>
    </div>
  );
}
