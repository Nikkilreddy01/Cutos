"use client";

import { useCallback, useMemo, useState } from "react";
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
import { Crosshair, ZoomIn, RefreshCcw } from "lucide-react";
import type { Investigation } from "@/lib/types";

/* ── Style factories ── */

function userNodeStyle(): React.CSSProperties {
  return {
    background: "#eef2ff",
    color: "#4338ca",
    border: "1px solid #818cf8",
    borderRadius: "50%",
    width: 90,
    height: 90,
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    fontSize: "11px",
    fontWeight: 600,
    fontFamily: "monospace",
  };
}

function hostNodeStyle(): React.CSSProperties {
  return {
    background: "#fffbeb",
    color: "#b45309",
    border: "1px solid #f59e0b",
    borderRadius: "8px",
    padding: "10px",
    fontSize: "12px",
    fontWeight: 600,
    fontFamily: "monospace",
  };
}

function criticalNodeStyle(): React.CSSProperties {
  return {
    background: "#fef2f2",
    color: "#b91c1c",
    border: "2px solid #ef4444",
    borderRadius: "8px",
    padding: "12px",
    fontSize: "12px",
    fontWeight: 700,
    fontFamily: "monospace",
  };
}

function techniqueNodeStyle(): React.CSSProperties {
  return {
    background: "#eff6ff",
    color: "#1d4ed8",
    border: "1px dashed #3b82f6",
    borderRadius: "8px",
    padding: "10px",
    fontSize: "10px",
    fontWeight: 600,
    fontFamily: "monospace",
    whiteSpace: "pre-line" as const,
  };
}

function edgeBase(color: string, width = 2, animated = true): Partial<Edge> {
  return {
    style: { stroke: color, strokeWidth: width },
    labelStyle: { fill: "#6b7280", fontSize: 9 },
    markerEnd: { type: MarkerType.ArrowClosed, color },
    animated,
  };
}

/** Map evidence_json node types to visual styles */
function nodeStyleForType(type?: string): React.CSSProperties {
  switch (type?.toLowerCase()) {
    case "user": case "identity": case "account": return userNodeStyle();
    case "host": case "endpoint": case "server": return hostNodeStyle();
    case "critical": case "c2": case "malware": case "alert": case "threat": return criticalNodeStyle();
    case "technique": case "mitre": case "tactic": case "tool": return techniqueNodeStyle();
    default: return hostNodeStyle();
  }
}

/** Map evidence_json edge types to visual styles */
function edgeStyleForType(type?: string): Partial<Edge> {
  switch (type?.toLowerCase()) {
    case "critical": case "attack": case "exploit":
      return { ...edgeBase("#ef4444", 3), labelStyle: { fill: "#dc2626", fontSize: 9, fontWeight: 600 } };
    case "lateral": case "movement": return edgeBase("#f59e0b");
    case "recon": case "discovery": return edgeBase("#3b82f6", 1, false);
    default: return edgeBase("#f59e0b");
  }
}

/* ── Convert evidence graph data → ReactFlow nodes/edges ── */

interface GraphNode { id: string; type?: string; label?: string }
interface GraphEdge { from?: string; source?: string; to?: string; target?: string; type?: string; label?: string }
interface EvidenceGraph { nodes?: GraphNode[]; edges?: GraphEdge[] }

function evidenceToReactFlow(graph: EvidenceGraph): { nodes: Node[]; edges: Edge[] } {
  const rfNodes: Node[] = (graph.nodes ?? []).map((n, i) => ({
    id: n.id,
    type: "default",
    data: { label: n.label ?? n.id },
    position: { x: 50 + i * 200, y: 150 + (i % 2 === 0 ? 0 : -70) },
    style: nodeStyleForType(n.type),
  }));

  const rfEdges: Edge[] = (graph.edges ?? []).map((e, i) => ({
    id: `e${i}`,
    source: e.from ?? e.source ?? "",
    target: e.to ?? e.target ?? "",
    label: e.label ?? e.type ?? "",
    ...edgeStyleForType(e.type),
  } as Edge));

  return { nodes: rfNodes, edges: rfEdges };
}

/** Generate a fallback graph from investigation metadata */
function generateFallbackGraph(inv: Investigation): { nodes: Node[]; edges: Edge[] } {
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  if (inv.user_id) {
    nodes.push({
      id: "user-0",
      type: "default",
      data: { label: inv.user_id },
      position: { x: 50, y: 150 },
      style: userNodeStyle(),
    });
  }
  if (inv.hostname) {
    nodes.push({
      id: "host-0",
      type: "default",
      data: { label: inv.hostname },
      position: { x: 280, y: 150 },
      style: hostNodeStyle(),
    });
    if (inv.user_id) {
      edges.push({
        id: "eu-0",
        source: "user-0",
        target: "host-0",
        label: "Session",
        ...edgeBase("#f59e0b"),
      } as Edge);
    }
  }
  if (inv.source_ip) {
    nodes.push({
      id: "ip-0",
      type: "default",
      data: { label: inv.source_ip },
      position: { x: 510, y: 150 },
      style: criticalNodeStyle(),
    });
    if (inv.hostname) {
      edges.push({
        id: "eh-0",
        source: "host-0",
        target: "ip-0",
        label: inv.finding_type ?? "Alert",
        ...edgeBase("#ef4444", 3),
      } as Edge);
    }
  }
  if (inv.mitre_techniques && inv.mitre_techniques.length > 0) {
    nodes.push({
      id: "technique-0",
      type: "default",
      data: { label: inv.mitre_techniques.slice(0, 3).join("\n") },
      position: { x: 380, y: 280 },
      style: techniqueNodeStyle(),
    });
    const lastNode = inv.source_ip ? "ip-0" : inv.hostname ? "host-0" : "user-0";
    edges.push({
      id: "et-0",
      source: lastNode,
      target: "technique-0",
      label: inv.mitre_techniques[0],
      ...edgeBase("#3b82f6", 1, false),
    } as Edge);
  }

  return { nodes, edges };
}

/* ── Legend ── */

const LEGEND = [
  { color: "#4338ca", label: "User / Identity" },
  { color: "#f59e0b", label: "Compromised Host" },
  { color: "#ef4444", label: "Critical Target" },
  { color: "#3b82f6", label: "MITRE Technique" },
];

/* ── Graph Inner ── */

function FitViewButton() {
  const { fitView } = useReactFlow();
  return (
    <Button
      variant="outline"
      size="sm"
      className="gap-1"
      onClick={() => fitView({ padding: 0.2 })}
    >
      <ZoomIn className="h-3.5 w-3.5" /> Fit
    </Button>
  );
}

function GraphInner({
  investigation,
  initialNodes,
  initialEdges,
}: {
  investigation: Investigation;
  initialNodes: Node[];
  initialEdges: Edge[];
}) {
  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);
  const [selectedNode, setSelectedNode] = useState<Node | null>(null);

  const onNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    setSelectedNode(node);
  }, []);

  const resetView = useCallback(() => {
    setNodes(initialNodes);
    setEdges(initialEdges);
    setSelectedNode(null);
  }, [setNodes, setEdges, initialNodes, initialEdges]);

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-[15px] font-bold">
            <span className="flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-primary" />
              Attack Graph — {investigation.investigation_id?.slice(0, 8) ?? "—"}…
            </span>
            <div className="flex gap-1">
              <Button variant="ghost" size="sm" className="gap-1 h-7 text-xs" onClick={resetView}>
                <RefreshCcw className="h-3 w-3" /> Reset
              </Button>
              <FitViewButton />
            </div>
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <div className="h-[320px]">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={onNodeClick}
              fitView
              fitViewOptions={{ padding: 0.2 }}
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
                showInteractive={false}
              />
              <MiniMap
                style={{
                  background: "hsl(0 0% 100%)",
                  border: "1px solid hsl(220 13% 91%)",
                  borderRadius: "8px",
                  width: 120,
                  height: 80,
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
                <div className="rounded-md border bg-card/90 p-2.5 backdrop-blur-sm">
                  <p className="mb-1.5 text-[9px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Legend
                  </p>
                  <div className="space-y-1">
                    {LEGEND.map((item) => (
                      <div key={item.label} className="flex items-center gap-1.5">
                        <div
                          className="h-2.5 w-2.5 rounded-sm"
                          style={{ backgroundColor: item.color }}
                        />
                        <span className="text-[10px]">{item.label}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </Panel>

              {/* Tags */}
              <Panel position="top-right">
                <div className="rounded-md border bg-card/90 p-2.5 backdrop-blur-sm">
                  <div className="flex flex-wrap gap-1 max-w-[200px]">
                    {(investigation.mitre_techniques ?? []).slice(0, 4).map((tech) => {
                      const sev = investigation.severity?.toLowerCase() ?? "info";
                      return (
                        <Badge
                          key={tech}
                          variant={
                            sev === "critical"
                              ? "critical"
                              : sev === "high"
                                ? "high"
                                : "medium"
                          }
                          className="text-[9px]"
                        >
                          {tech}
                        </Badge>
                      );
                    })}
                  </div>
                </div>
              </Panel>
            </ReactFlow>
          </div>
        </CardContent>
      </Card>

      {/* Selected Node Details */}
      {selectedNode && (
        <Card>
          <CardContent className="flex items-center gap-6 p-3">
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">
                Selected Node
              </p>
              <p className="font-mono text-sm font-medium">
                {String(selectedNode.data?.label ?? selectedNode.id).replace(/\n/g, " ")}
              </p>
            </div>
            <div>
              <p className="text-[10px] uppercase tracking-wider text-muted-foreground">
                Connections
              </p>
              <p className="text-sm tabular-nums">
                {edges.filter(
                  (e) =>
                    e.source === selectedNode.id || e.target === selectedNode.id,
                ).length}{" "}
                edges
              </p>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}

/* ── Public component ── */

export function InvestigationGraph({
  investigation,
  graphData,
}: {
  investigation: Investigation;
  graphData?: { nodes?: Array<{ id: string; type?: string; label?: string }>; edges?: Array<{ from?: string; source?: string; to?: string; target?: string; type?: string; label?: string }> } | null;
}) {
  const { nodes, edges } = useMemo(() => {
    if (graphData && graphData.nodes && graphData.nodes.length > 0) {
      return evidenceToReactFlow(graphData);
    }
    return generateFallbackGraph(investigation);
  }, [investigation, graphData]);

  return (
    <ReactFlowProvider>
      <GraphInner
        investigation={investigation}
        initialNodes={nodes}
        initialEdges={edges}
      />
    </ReactFlowProvider>
  );
}
