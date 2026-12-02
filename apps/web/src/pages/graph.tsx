import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link2, Network, Plus } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Asset, GraphData, GraphEdge, GraphNode, Page } from "@/lib/types";
import { formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, EmptyState, Field, Input, PageHeader, Select } from "@/components/ui";

const NODE_STYLE: Record<string, { fill: string; stroke: string; text: string; label: string }> = {
  project: { fill: "#0c1c33", stroke: "#38bdf8", text: "#bae6fd", label: "Project" },
  asset: { fill: "#0a1f24", stroke: "#22d3ee", text: "#a5f3fc", label: "Asset" },
  dependency: { fill: "#1a1630", stroke: "#a78bfa", text: "#ddd6fe", label: "Dependency" },
  finding: { fill: "#2a1015", stroke: "#f87171", text: "#fecaca", label: "Finding" },
  external: { fill: "#1a1a1a", stroke: "#64748b", text: "#cbd5e1", label: "External" },
};

const EDGE_COLOR: Record<string, string> = {
  contains: "#0ea5e9",
  uses_dependency: "#8b5cf6",
  contains_vulnerability: "#ef4444",
  uses_api: "#22d3ee",
  communicates_with: "#34d399",
  builds: "#fbbf24",
};

interface Positioned extends GraphNode {
  x: number;
  y: number;
}

function layout(nodes: GraphNode[]) {
  const groups: Record<string, GraphNode[]> = {};
  for (const node of nodes) {
    const key = node.type === "dependency" ? "dependency" : node.type;
    groups[key] = groups[key] ?? [];
    groups[key].push(node);
  }
  const order = ["project", "asset", "external", "dependency", "finding"];
  const rows = 12;
  const colWidth = 230;
  const rowHeight = 58;
  let offset = 30;
  const positioned: Positioned[] = [];
  let maxRows = 1;
  for (const type of order) {
    const items = groups[type] ?? [];
    if (!items.length) continue;
    const columns = Math.ceil(items.length / rows);
    maxRows = Math.max(maxRows, Math.min(items.length, rows));
    items.forEach((node, index) => {
      const column = Math.floor(index / rows);
      const row = index % rows;
      positioned.push({ ...node, x: offset + column * colWidth, y: 60 + row * rowHeight });
    });
    offset += columns * colWidth + 50;
  }
  return { positioned, width: Math.max(offset + 100, 700), height: Math.max(360, 120 + maxRows * rowHeight) };
}

export function GraphPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [projectId, setProjectId] = useState("");
  const [includeFindings, setIncludeFindings] = useState(true);
  const [relOpen, setRelOpen] = useState(false);
  const [sourceId, setSourceId] = useState("");
  const [targetMode, setTargetMode] = useState("asset");
  const [targetId, setTargetId] = useState("");
  const [targetLabel, setTargetLabel] = useState("");
  const [kind, setKind] = useState("uses_api");
  const [evidence, setEvidence] = useState("");

  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<{ id: string; name: string }[]>("/projects") });
  const assets = useQuery({ queryKey: ["assets", "graph"], queryFn: () => api.get<Page<Asset>>("/assets?size=100") });
  const graph = useQuery({
    queryKey: ["graph", projectId, includeFindings],
    queryFn: () => api.get<GraphData>(`/graph${queryString({ project_id: projectId, include_findings: includeFindings })}`),
  });

  const reconcil = useMemo(() => (graph.data ? layout(graph.data.nodes) : null), [graph.data]);
  const coords = useMemo(() => new Map((reconcil?.positioned ?? []).map((node) => [node.id, node])), [reconcil]);

  const createRelation = useMutation({
    mutationFn: () =>
      api.post("/graph/relationships", {
        source_asset_id: sourceId,
        target_asset_id: targetMode === "asset" ? targetId : null,
        target_label: targetMode === "external" ? targetLabel : null,
        kind,
        evidence,
      }),
    onSuccess: () => {
      toast.success("Relationship recorded");
      setRelOpen(false);
      setEvidence("");
      setTargetId("");
      setTargetLabel("");
      void queryClient.invalidateQueries({ queryKey: ["graph"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not record relationship"),
  });

  const openNode = (node: GraphNode) => {
    const [type, id] = node.id.split(":");
    if (type === "asset") navigate(`/assets/${id}`);
    else if (type === "finding") navigate(`/findings/${id}`);
    else if (type === "project") navigate(`/projects/${id}`);
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Attack surface relationships"
        title="Security graph"
        description="Projects, assets, dependency inventory, declared relationships and open findings — every edge comes from a stored record."
        actions={can("assets:write") ? <Button size="sm" variant="outline" onClick={() => setRelOpen(true)}><Plus className="h-3.5 w-3.5" /> Add relationship</Button> : undefined}
      />

      <Card>
        <CardContent className="flex flex-wrap items-end gap-3">
          <Field label="Project"><Select value={projectId} onChange={(event) => setProjectId(event.target.value)} className="w-48"><option value="">All projects</option>{projects.data?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</Select></Field>
          <label className="flex h-9 items-center gap-2 rounded border border-border px-2.5 text-xs text-muted"><input type="checkbox" checked={includeFindings} onChange={(event) => setIncludeFindings(event.target.checked)} /> Include findings</label>
          <div className="ml-auto flex flex-wrap gap-2">
            {Object.entries(NODE_STYLE).map(([type, style]) => (
              <span key={type} className="flex items-center gap-1.5 text-[10px] text-muted-foreground"><span className="h-2 w-2 rounded-full" style={{ backgroundColor: style.stroke }} /> {style.label}</span>
            ))}
          </div>
        </CardContent>
      </Card>

      {graph.isLoading ? <PageLoader message="Building graph" /> : null}
      {graph.error ? <PageError error={graph.error} /> : null}
      {graph.data && graph.data.nodes.length === 0 ? (
        <Card><EmptyState icon={<Network className="h-5 w-5" />} title="Nothing to graph yet" description="Register assets and connect them to projects. Dependencies appear after SCA or container scans." /></Card>
      ) : null}
      {reconcil && graph.data?.nodes.length ? (
        <Card className="overflow-hidden">
          <CardHeader className="flex-row items-center justify-between">
            <div><CardTitle>Graph</CardTitle><CardDescription>{graph.data.legend_basis ?? "Persisted relationships only."}{graph.data.truncated ? " Display truncated for readability." : ""}</CardDescription></div>
            <span className="text-[10px] text-muted-foreground">{graph.data.nodes.length} nodes · {graph.data.edges.length} edges</span>
          </CardHeader>
          <div className="overflow-auto bg-[#050b16] scrollbar-thin">
            <svg width={reconcil.width} height={reconcil.height} role="img" aria-label="Asset relationship graph">
              {graph.data.edges.map((edge: GraphEdge) => {
                const source = coords.get(edge.source);
                const target = coords.get(edge.target);
                if (!source || !target) return null;
                return <line key={edge.id} x1={source.x + 150} y1={source.y + 18} x2={target.x} y2={target.y + 18} stroke={EDGE_COLOR[edge.kind] ?? "#334155"} strokeOpacity={0.45} strokeWidth={1.2} strokeDasharray={edge.kind === "contains_vulnerability" ? "3 2" : undefined} />;
              })}
              {reconcil.positioned.map((node) => {
                const style = NODE_STYLE[node.type] ?? NODE_STYLE.external;
                const severity = node.meta?.severity as Record<string, number> | undefined;
                const critical = node.type === "finding" && node.meta?.severity === "critical";
                return (
                  <g key={node.id} onClick={() => openNode(node)} className="cursor-pointer" role="button" tabIndex={0} onKeyDown={(event) => { if (event.key === "Enter") openNode(node); }}>
                    <rect x={node.x} y={node.y} width={150} height={36} rx={6} fill={style.fill} stroke={style.stroke} strokeWidth={critical ? 1.8 : 1} />
                    <text x={node.x + 8} y={node.y + 15} fill={style.text} fontSize={9} opacity={0.65}>{node.type.toUpperCase()}</text>
                    <text x={node.x + 8} y={node.y + 27} fill={style.text} fontSize={10}>{node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label}</text>
                    {severity && Object.keys(severity).length ? <text x={node.x + 150 - 6} y={node.y + 15} textAnchor="end" fill="#f87171" fontSize={8}>{severity.critical ? `${severity.critical} CRIT` : ""}</text> : null}
                  </g>
                );
              })}
            </svg>
          </div>
          <CardContent className="border-t border-border text-[10px] text-muted-foreground">
            Click a node to open it. Edges are evidence-backed: asset-to-project assignment, dependency inventory, declared relationships, and finding records.
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader><CardTitle>Declared relationships</CardTitle><CardDescription>Documented connections between assets and external services. These are not inferred from traffic.</CardDescription></CardHeader>
        <CardContent className="text-[11px] text-muted">
          <p className="flex items-start gap-2"><Link2 className="mt-0.5 h-3.5 w-3.5 text-primary" /> Use “Add relationship” to record that a mobile app calls an API, a repository builds an application, or an asset communicates with an external service. The evidence note is retained.</p>
        </CardContent>
      </Card>

      <Dialog
        open={relOpen}
        onOpenChange={setRelOpen}
        title="Add asset relationship"
        description="Record only relationships you can substantiate. The evidence note is stored with the edge."
        footer={<><Button variant="ghost" onClick={() => setRelOpen(false)}>Cancel</Button><Button disabled={!sourceId || (targetMode === "asset" ? !targetId : targetLabel.length < 2) || evidence.trim().length < 5} loading={createRelation.isPending} onClick={() => createRelation.mutate()}>Save relationship</Button></>}
      >
        <div className="space-y-3">
          <Field label="Source asset" required><Select value={sourceId} onChange={(event) => setSourceId(event.target.value)}><option value="">Select source</option>{assets.data?.items.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}</Select></Field>
          <Field label="Target type"><Select value={targetMode} onChange={(event) => setTargetMode(event.target.value)}><option value="asset">Registered asset</option><option value="external">External service</option></Select></Field>
          {targetMode === "asset" ? (
            <Field label="Target asset" required><Select value={targetId} onChange={(event) => setTargetId(event.target.value)}><option value="">Select target</option>{assets.data?.items.filter((asset) => asset.id !== sourceId).map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}</Select></Field>
          ) : (
            <Field label="External target label" required><Input value={targetLabel} onChange={(event) => setTargetLabel(event.target.value)} placeholder="Payments provider API" /></Field>
          )}
          <Field label="Relationship"><Select value={kind} onChange={(event) => setKind(event.target.value)}>{["uses_api", "communicates_with", "builds", "uses_dependency"].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}</Select></Field>
          <Field label="Evidence" required hint="At least 5 characters, e.g. architecture reference or ticket."><Input value={evidence} onChange={(event) => setEvidence(event.target.value)} placeholder="ARCH-42 service diagram" /></Field>
        </div>
      </Dialog>
    </div>
  );
}
