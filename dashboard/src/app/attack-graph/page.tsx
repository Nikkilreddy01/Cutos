"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  Panel,
  useNodesState,
  useEdgesState,
  useReactFlow,
  ReactFlowProvider,
  MarkerType,
  type Node,
  type Edge,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Crosshair,
  RefreshCcw,
  ZoomIn,
  ExternalLink,
  Eye,
  EyeOff,
  Loader2,
} from "lucide-react";
import type { Investigation } from "@/lib/types";

/* ── Types for API investigation list ── */
interface InvListResponse {
  investigations: Investigation[];
  total: number;
}

/* ── Types for evidence graph data from ClickHouse ── */
interface GraphNode { id: string; type?: string; label?: string }
interface GraphEdge { from?: string; source?: string; to?: string; target?: string; type?: string; label?: string }
interface EvidenceGraph { nodes?: GraphNode[]; edges?: GraphEdge[] }

/* ── Style factories ── */

function userStyle(): React.CSSProperties {
  return {
    background: "#eef2ff", color: "#4338ca", border: "1px solid #818cf8",
    borderRadius: "50%", width: 90, height: 90, display: "flex",
    alignItems: "center", justifyContent: "center",
    fontSize: "11px", fontWeight: 600, fontFamily: "monospace",
  };
}
function hostStyle(): React.CSSProperties {
  return {
    background: "#fffbeb", color: "#b45309", border: "1px solid #f59e0b",
    borderRadius: "8px", padding: "10px",
    fontSize: "12px", fontWeight: 600, fontFamily: "monospace",
  };
}
function critStyle(): React.CSSProperties {
  return {
    background: "#fef2f2", color: "#b91c1c", border: "2px solid #ef4444",
    borderRadius: "8px", padding: "12px",
    fontSize: "12px", fontWeight: 700, fontFamily: "monospace",
  };
}
function techStyle(): React.CSSProperties {
  return {
    background: "#eff6ff", color: "#1d4ed8", border: "1px dashed #3b82f6",
    borderRadius: "8px", padding: "10px",
    fontSize: "10px", fontWeight: 600, fontFamily: "monospace",
    whiteSpace: "pre-line" as const,
  };
}

/** Map evidence_json node types to visual styles */
function nodeStyleForType(type?: string): React.CSSProperties {
  switch (type?.toLowerCase()) {
    case "user":
    case "identity":
    case "account":
      return userStyle();
    case "host":
    case "endpoint":
    case "server":
      return hostStyle();
    case "critical":
    case "c2":
    case "malware":
    case "alert":
    case "threat":
      return critStyle();
    case "technique":
    case "mitre":
    case "tactic":
    case "tool":
      return techStyle();
    default:
      return hostStyle();
  }
}

function edgeBase(color: string, w = 2, animated = true): Partial<Edge> {
  return {
    style: { stroke: color, strokeWidth: w },
    labelStyle: { fill: "#6b7280", fontSize: 9 },
    markerEnd: { type: MarkerType.ArrowClosed, color },
    animated,
  };
}

/** Map evidence_json edge types to visual styles */
function edgeStyleForType(type?: string): Partial<Edge> {
  switch (type?.toLowerCase()) {
    case "critical":
    case "attack":
    case "exploit":
      return { ...edgeBase("#ef4444", 3), labelStyle: { fill: "#dc2626", fontSize: 9, fontWeight: 600 } };
    case "lateral":
    case "movement":
      return edgeBase("#f59e0b");
    case "recon":
    case "discovery":
      return edgeBase("#3b82f6", 1, false);
    default:
      return edgeBase("#f59e0b");
  }
}

/* ── Convert evidence_json graph → ReactFlow nodes/edges ── */

interface InvGraph { nodes: Node[]; edges: Edge[] }

function evidenceToReactFlow(
  invId: string,
  graph: EvidenceGraph,
  yOffset: number,
): InvGraph {
  const rfNodes: Node[] = (graph.nodes ?? []).map((n, i) => ({
    id: `${invId}-${n.id}`,
    type: "default",
    data: { label: n.label ?? n.id, invId },
    position: { x: 50 + i * 200, y: yOffset + (i % 2 === 0 ? 0 : -60) },
    style: nodeStyleForType(n.type),
  }));

  const rfEdges: Edge[] = (graph.edges ?? []).map((e, i) => {
    const src = `${invId}-${e.from ?? e.source ?? ""}`;
    const tgt = `${invId}-${e.to ?? e.target ?? ""}`;
    return {
      id: `${invId}-e${i}`,
      source: src,
      target: tgt,
      label: e.label ?? e.type ?? "",
      ...edgeStyleForType(e.type),
      data: { invId },
    } as Edge;
  });

  return { nodes: rfNodes, edges: rfEdges };
}

/** Minimal fallback graph when no evidence_json exists */
function fallbackGraph(inv: Investigation, yOffset: number): InvGraph {
  const invId = inv.investigation_id;
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  if (inv.user_id) {
    nodes.push({
      id: `${invId}-user`,
      type: "default",
      data: { label: inv.user_id, invId },
      position: { x: 50, y: yOffset },
      style: userStyle(),
    });
  }
  if (inv.hostname) {
    nodes.push({
      id: `${invId}-host`,
      type: "default",
      data: { label: inv.hostname, invId },
      position: { x: 280, y: yOffset },
      style: hostStyle(),
    });
    if (inv.user_id) {
      edges.push({
        id: `${invId}-e0`,
        source: `${invId}-user`,
        target: `${invId}-host`,
        label: "Session",
        ...edgeBase("#f59e0b"),
        data: { invId },
      } as Edge);
    }
  }
  if (inv.source_ip) {
    nodes.push({
      id: `${invId}-ip`,
      type: "default",
      data: { label: inv.source_ip, invId },
      position: { x: 510, y: yOffset },
      style: critStyle(),
    });
    if (inv.hostname) {
      edges.push({
        id: `${invId}-e1`,
        source: `${invId}-host`,
        target: `${invId}-ip`,
        label: inv.finding_type ?? "Alert",
        ...edgeBase("#ef4444", 3),
        data: { invId },
      } as Edge);
    }
  }
  return { nodes, edges };
}

/* ── Legend ── */

const LEGEND = [
  { color: "#4338ca", label: "User / Identity" },
  { color: "#f59e0b", label: "Compromised Host" },
  { color: "#ef4444", label: "Critical Target / C2" },
  { color: "#3b82f6", label: "MITRE Technique" },
];

const SEV_VARIANT: Record<string, "critical" | "high" | "medium" | "low" | "info"> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
};

/* ── FitView button ── */

function FitViewButton() {
  const { fitView } = useReactFlow();
  return (
    <Button variant="outline" size="sm" className="gap-1" onClick={() => fitView({ padding: 0.12 })}>
      <ZoomIn className="h-3.5 w-3.5" /> Fit View
    </Button>
  );
}

/* ── Main graph inner component ── */

function AttackGraphInner() {
  const [allCases, setAllCases] = useState<Investigation[]>([]);
  const [graphCache, setGraphCache] = useState<Record<string, InvGraph>>({});
  const [apiLoading, setApiLoading] = useState(true);
  const [apiError, setApiError] = useState<string | null>(null);

  // Fetch investigation list from API
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/investigations?limit=50");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json: InvListResponse = await res.json();
        if (!cancelled) {
          setAllCases(json.investigations ?? []);
          setApiError(null);
        }
      } catch (err) {
        if (!cancelled) setApiError(err instanceof Error ? err.message : "Failed to fetch");
      } finally {
        if (!cancelled) setApiLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  // Fetch evidence graphs for each investigation (rate-limited sequential)
  useEffect(() => {
    if (allCases.length === 0) return;
    let cancelled = false;
    (async () => {
      const cache: Record<string, InvGraph> = {};
      let yOff = 0;
      for (const inv of allCases) {
        if (cancelled) break;
        try {
          const res = await fetch(`/api/investigations/${inv.investigation_id}`);
          if (res.ok) {
            const detail = await res.json();
            const hunterGraph: EvidenceGraph | null = detail.attack_graph?.hunter;
            if (hunterGraph && hunterGraph.nodes && hunterGraph.nodes.length > 0) {
              cache[inv.investigation_id] = evidenceToReactFlow(inv.investigation_id, hunterGraph, yOff);
            } else {
              cache[inv.investigation_id] = fallbackGraph(inv, yOff);
            }
          } else {
            cache[inv.investigation_id] = fallbackGraph(inv, yOff);
          }
        } catch {
          cache[inv.investigation_id] = fallbackGraph(inv, yOff);
        }
        yOff += 180;
      }
      if (!cancelled) setGraphCache(cache);
    })();
    return () => { cancelled = true; };
  }, [allCases]);

  const [visible, setVisible] = useState<Set<string>>(new Set());

  // Initialize visibility when cases load
  useEffect(() => {
    if (allCases.length > 0 && visible.size === 0) {
      setVisible(new Set(allCases.map((c) => c.investigation_id)));
    }
  }, [allCases, visible.size]);

  const [selectedNode, setSelectedNode] = useState<Node | null>(null);

  // Build combined graph from cached evidence
  const { nodes: initNodes, edges: initEdges } = useMemo(() => {
    const allNodes: Node[] = [];
    const allEdges: Edge[] = [];
    for (const inv of allCases) {
      if (!visible.has(inv.investigation_id)) continue;
      const g = graphCache[inv.investigation_id];
      if (g) {
        allNodes.push(...g.nodes);
        allEdges.push(...g.edges);
      }
    }
    return { nodes: allNodes, edges: allEdges };
  }, [allCases, visible, graphCache]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initEdges);

  // Sync when initNodes/initEdges change
  useMemo(() => {
    setNodes(initNodes);
    setEdges(initEdges);
    setSelectedNode(null);
  }, [initNodes, initEdges, setNodes, setEdges]);

  const toggleInv = useCallback((id: string) => {
    setVisible((prev) => {
      const next = new Set(Array.from(prev));
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const showAll = useCallback(() => {
    setVisible(new Set(allCases.map((c) => c.investigation_id)));
  }, [allCases]);

  const onNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    setSelectedNode(node);
  }, []);

  const resetView = useCallback(() => {
    setNodes(initNodes);
    setEdges(initEdges);
    setSelectedNode(null);
  }, [initNodes, initEdges, setNodes, setEdges]);

  const selectedInvId = selectedNode?.data?.invId as string | undefined;
  const selectedInv = selectedInvId ? allCases.find((c) => c.investigation_id === selectedInvId) : undefined;

  const graphsLoaded = Object.keys(graphCache).length > 0;

  // Loading state
  if (apiLoading) {
    return (
      <div className="flex h-[60vh] items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
        <span className="ml-3 text-sm text-muted-foreground">Loading investigations…</span>
      </div>
    );
  }

  if (apiError) {
    return (
      <div className="flex h-[60vh] items-center justify-center">
        <div className="rounded-lg border border-destructive/50 bg-destructive/10 p-6 text-center max-w-md">
          <p className="text-sm font-medium text-destructive">Failed to load investigation data</p>
          <p className="mt-1 text-xs text-muted-foreground">{apiError}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[26px] font-bold tracking-tight">Attack Graph — Overview</h1>
          <p className="text-sm text-muted-foreground">
            Combined attack paths across {visible.size} of {allCases.length} investigations
            {!graphsLoaded && " (loading graphs…)"}
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" className="gap-1" onClick={showAll}>
            Show All
          </Button>
          <Button variant="outline" size="sm" className="gap-1" onClick={resetView}>
            <RefreshCcw className="h-3.5 w-3.5" /> Reset
          </Button>
          <FitViewButton />
        </div>
      </div>

      {/* Investigation Toggle Bar */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 p-3">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground mr-1">
            Investigations:
          </span>
          {allCases.map((inv) => {
            const isOn = visible.has(inv.investigation_id);
            const sev = inv.severity?.toLowerCase() ?? "info";
            return (
              <Button
                key={inv.investigation_id}
                variant={isOn ? "secondary" : "ghost"}
                size="sm"
                className={`gap-1.5 h-7 text-[11px] ${!isOn ? "opacity-40" : ""}`}
                onClick={() => toggleInv(inv.investigation_id)}
              >
                {isOn ? <Eye className="h-3 w-3" /> : <EyeOff className="h-3 w-3" />}
                <Badge variant={SEV_VARIANT[sev] ?? "info"} className="text-[9px] px-1 py-0">
                  {sev}
                </Badge>
                {inv.investigation_id.slice(0, 8)}…
              </Button>
            );
          })}
        </CardContent>
      </Card>

      {/* Graph Canvas */}
      <Card className="overflow-hidden">
        <div className="h-[calc(100vh-310px)]">
          {nodes.length === 0 ? (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              {graphsLoaded ? "No investigations selected — toggle at least one above" : "Loading attack graphs…"}
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              fitView
              fitViewOptions={{ padding: 0.12 }}
              proOptions={{ hideAttribution: true }}
              style={{ background: "hsl(220 14% 96%)" }}
            >
              <Background color="hsl(215 16% 80%)" gap={20} size={1} />
              <Controls
                style={{
                  background: "hsl(0 0% 100%)",
                  border: "1px solid hsl(220 13% 91%)",
                  borderRadius: "8px",
                }}
              />
              <MiniMap
                style={{
                  background: "hsl(0 0% 100%)",
                  border: "1px solid hsl(220 13% 91%)",
                  borderRadius: "8px",
                }}
                nodeColor={(node) => {
                  const border = (node.style?.border as string) ?? "";
                  if (border.includes("#ef4444")) return "#ef4444";
                  if (border.includes("#f59e0b")) return "#f59e0b";
                  if (border.includes("#4338ca")) return "#4338ca";
                  if (border.includes("#3b82f6")) return "#3b82f6";
                  return "#64748b";
                }}
                maskColor="rgba(255,255,255,0.7)"
              />

              {/* Legend */}
              <Panel position="top-left">
                <div className="rounded-md border bg-card/90 p-3 backdrop-blur-sm">
                  <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Legend
                  </p>
                  <div className="space-y-1.5">
                    {LEGEND.map((item) => (
                      <div key={item.label} className="flex items-center gap-2">
                        <div className="h-3 w-3 rounded-sm" style={{ backgroundColor: item.color }} />
                        <span className="text-[11px]">{item.label}</span>
                      </div>
                    ))}
                    <div className="flex items-center gap-2">
                      <div className="h-px w-3 bg-foreground" style={{ borderBottom: "2px dashed #f59e0b" }} />
                      <span className="text-[11px]">Animated = Active path</span>
                    </div>
                  </div>
                </div>
              </Panel>

              {/* Visible Investigations */}
              <Panel position="top-right">
                <div className="rounded-md border bg-card/90 p-3 backdrop-blur-sm max-w-[220px]">
                  <p className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Showing
                  </p>
                  <div className="space-y-1">
                    {allCases.filter((c) => visible.has(c.investigation_id)).map((inv) => (
                      <Link key={inv.investigation_id} href={`/investigations/${inv.investigation_id}`}>
                        <Badge
                          variant={SEV_VARIANT[inv.severity?.toLowerCase()] ?? "info"}
                          className="text-[9px] cursor-pointer hover:opacity-80 transition-opacity"
                        >
                          {inv.investigation_id.slice(0, 8)}…
                        </Badge>
                      </Link>
                    ))}
                  </div>
                </div>
              </Panel>
            </ReactFlow>
          )}
        </div>
      </Card>

      {/* Selected Node Details */}
      {selectedNode && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center justify-between text-[15px] font-bold">
              <span className="flex items-center gap-2">
                <Crosshair className="h-4 w-4 text-primary" />
                Node Details — {String(selectedNode.data?.label ?? selectedNode.id).replace(/\n/g, " ")}
              </span>
              {selectedInv && (
                <Link href={`/investigations/${selectedInv.investigation_id}`}>
                  <Button variant="outline" size="sm" className="gap-1 h-7 text-xs">
                    <ExternalLink className="h-3 w-3" />
                    Open Investigation
                  </Button>
                </Link>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="grid gap-3 md:grid-cols-4">
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Node ID</p>
              <p className="font-mono text-sm">{selectedNode.id}</p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Label</p>
              <p className="text-sm">{String(selectedNode.data?.label ?? "—").replace(/\n/g, " ")}</p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Investigation</p>
              <p className="text-sm font-mono">{selectedInvId ? `${selectedInvId.slice(0,8)}…` : "—"}</p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Connections</p>
              <p className="text-sm tabular-nums">
                {edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id).length} edges
              </p>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

export default function AttackGraphPage() {
  return (
    <ReactFlowProvider>
      <AttackGraphInner />
    </ReactFlowProvider>
  );
}