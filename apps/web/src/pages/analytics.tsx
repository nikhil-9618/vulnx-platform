import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Activity, Clock, FileSearch, ShieldCheck } from "lucide-react";
import { api, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Page, Project } from "@/lib/types";
import { titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { DistributionBars, ScannerBars, SeverityDonut } from "@/components/charts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, Field, MetricCard, PageHeader, Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";

interface Overview {
  window_days: number;
  totals: { findings: number; open: number; resolved: number };
  created_trend: { date: string; count: number }[];
  resolved_trend: { date: string; count: number }[];
  severity_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  category_distribution: { category: string; count: number }[];
  mttr_days: { overall: number | null; by_severity: Record<string, number | null>; samples: number; definition: string };
  project_comparison: { project_id: string; project: string; open: number; critical: number; resolved: number }[];
  scanner_success: { engine: string; completed: number; failed: number; success_rate: number | null }[];
  assessments_by_day: { date: string; count: number }[];
  data_quality: { basis: string; estimated_metrics: string[]; notes: string[] };
  filters: Record<string, string | null>;
}

const tooltipStyle = { backgroundColor: "#0b1526", border: "1px solid #1e293b", borderRadius: 8, fontSize: 12, color: "#e2e8f0" };

export function AnalyticsPage() {
  const { can } = useAuth();
  const [days, setDays] = useState("30");
  const [projectId, setProjectId] = useState("");
  const [assetId, setAssetId] = useState("");
  const [severity, setSeverity] = useState("");
  const [engine, setEngine] = useState("");

  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects"), enabled: can("projects:read") });
  const assets = useQuery({ queryKey: ["assets", "analytics"], queryFn: () => api.get<Page<{ id: string; name: string }>>("/assets?size=100") });
  const data = useQuery({
    queryKey: ["analytics", days, projectId, assetId, severity, engine],
    queryFn: () => api.get<Overview>(`/analytics/overview${queryString({ days, project_id: projectId, asset_id: assetId, severity, engine })}`),
  });

  if (data.isLoading) return <PageLoader message="Loading analytics" />;
  if (data.error || !data.data) return <PageError error={data.error} />;
  const overview = data.data;

  const maxDate = new Date();
  const trendMap = new Map<string, { date: string; created: number; resolved: number }>();
  for (let i = Number(days) - 1; i >= 0; i -= 1) {
    const date = new Date(maxDate);
    date.setDate(date.getDate() - i);
    const key = date.toISOString().slice(0, 10);
    trendMap.set(key, { date: key.slice(5), created: 0, resolved: 0 });
  }
  overview.created_trend.forEach((point) => {
    const entry = trendMap.get(point.date);
    if (entry) entry.created = point.count;
  });
  overview.resolved_trend.forEach((point) => {
    const entry = trendMap.get(point.date);
    if (entry) entry.resolved = point.count;
  });
  const trend = Array.from(trendMap.values());

  return (
    <div className="space-y-5">
      <PageHeader eyebrow="Measured, not estimated" title="Analytics" description="Charts are built from persisted findings, assessments and scan jobs. Empty windows stay empty." />

      <Card>
        <CardContent className="flex flex-wrap items-end gap-2">
          <Field label="Window"><Select value={days} onChange={(event) => setDays(event.target.value)} className="w-28">{["7", "30", "90", "180", "365"].map((value) => <option key={value} value={value}>{value} days</option>)}</Select></Field>
          <Field label="Project"><Select value={projectId} onChange={(event) => setProjectId(event.target.value)} className="w-44"><option value="">All projects</option>{projects.data?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}</Select></Field>
          <Field label="Asset"><Select value={assetId} onChange={(event) => setAssetId(event.target.value)} className="w-44"><option value="">All assets</option>{assets.data?.items.map((asset) => <option key={asset.id} value={asset.id}>{asset.name}</option>)}</Select></Field>
          <Field label="Severity"><Select value={severity} onChange={(event) => setSeverity(event.target.value)} className="w-32"><option value="">All</option>{["critical", "high", "medium", "low", "info"].map((value) => <option key={value} value={value}>{titleCase(value)}</option>)}</Select></Field>
          <Field label="Engine"><Select value={engine} onChange={(event) => setEngine(event.target.value)} className="w-40"><option value="">All engines</option>{["http_passive", "zap", "openapi", "semgrep", "osv", "trivy", "mobsf"].map((value) => <option key={value} value={value}>{value}</option>)}</Select></Field>
          <p className="pb-2 text-[10px] text-muted-foreground">Sums cover {overview.window_days} days of record timestamps.</p>
        </CardContent>
      </Card>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard label="Findings" value={overview.totals.findings} icon={<FileSearch className="h-4 w-4" />} hint="Matching filters" />
        <MetricCard label="Open" value={overview.totals.open} tone="high" icon={<Activity className="h-4 w-4" />} hint="Not yet fixed" />
        <MetricCard label="Resolved" value={overview.totals.resolved} tone="success" icon={<ShieldCheck className="h-4 w-4" />} hint="Fixed / accepted" />
        <MetricCard label="Mean time to remediate" value={overview.mttr_days.overall !== null ? `${overview.mttr_days.overall.toFixed(1)}d` : "—"} icon={<Clock className="h-4 w-4" />} hint={`${overview.mttr_days.samples} resolved samples`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader><CardTitle>Introduced vs resolved</CardTitle><CardDescription>Daily counts inside the selected window. No interpolation.</CardDescription></CardHeader>
          <CardContent>
            <ResponsiveContainer width="100%" height={260}>
              <AreaChart data={trend} margin={{ left: -20, right: 8, top: 8 }}>
                <defs>
                  <linearGradient id="createdFill" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#f87171" stopOpacity={0.35} /><stop offset="95%" stopColor="#f87171" stopOpacity={0.02} /></linearGradient>
                  <linearGradient id="resolvedFill" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#34d399" stopOpacity={0.35} /><stop offset="95%" stopColor="#34d399" stopOpacity={0.02} /></linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis dataKey="date" tick={{ fill: "#64748b", fontSize: 10 }} tickLine={false} axisLine={false} minTickGap={25} />
                <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend iconType="circle" iconSize={7} wrapperStyle={{ fontSize: 11 }} />
                <Area type="monotone" dataKey="created" name="Introduced" stroke="#f87171" fill="url(#createdFill)" strokeWidth={1.5} />
                <Area type="monotone" dataKey="resolved" name="Resolved" stroke="#34d399" fill="url(#resolvedFill)" strokeWidth={1.5} />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Severity distribution</CardTitle><CardDescription>Findings matching the current filters.</CardDescription></CardHeader>
          <CardContent><SeverityDonut data={overview.severity_distribution} /></CardContent>
        </Card>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        <Card>
          <CardHeader><CardTitle>By category</CardTitle><CardDescription>Top vulnerability categories.</CardDescription></CardHeader>
          <CardContent><DistributionBars data={overview.category_distribution.map((item) => ({ name: titleCase(item.category), value: item.count }))} /></CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Scanner success rate</CardTitle><CardDescription>Completed vs failed jobs in this organization.</CardDescription></CardHeader>
          <CardContent><ScannerBars data={overview.scanner_success} /></CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Assessments per day</CardTitle><CardDescription>Finished runs only.</CardDescription></CardHeader>
          <CardContent>
            {overview.assessments_by_day.length ? (
              <ResponsiveContainer width="100%" height={210}>
                <BarChart data={overview.assessments_by_day}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis dataKey="date" tick={{ fill: "#64748b", fontSize: 9 }} tickLine={false} axisLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="count" fill="#38bdf8" name="Assessments" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <p className="py-16 text-center text-xs text-muted-foreground">No completed assessments in this window.</p>}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.3fr_1fr]">
        <Card>
          <CardHeader><CardTitle>Project comparison</CardTitle><CardDescription>Open, critical and resolved counts by project.</CardDescription></CardHeader>
          {overview.project_comparison.length ? (
            <Table>
              <THead><TR><TH>Project</TH><TH>Open</TH><TH>Critical</TH><TH>Resolved</TH></TR></THead>
              <TBody>{overview.project_comparison.map((row) => <TR key={row.project_id}><TD className="text-xs">{row.project}</TD><TD className="text-xs tabular-nums">{row.open}</TD><TD className={`text-xs tabular-nums ${row.critical ? "text-severity-critical" : ""}`}>{row.critical}</TD><TD className="text-xs tabular-nums">{row.resolved}</TD></TR>)}</TBody>
            </Table>
          ) : <p className="py-8 text-center text-xs text-muted-foreground">No project-linked findings.</p>}
        </Card>
        <Card>
          <CardHeader><CardTitle>MTTR by severity</CardTitle><CardDescription>Mean days to resolve, where a resolution timestamp exists.</CardDescription></CardHeader>
          <CardContent className="space-y-2">
            {Object.keys(overview.mttr_days.by_severity).length ? Object.entries(overview.mttr_days.by_severity).map(([key, value]) => (
              <div key={key} className="flex items-center justify-between rounded border border-border bg-[#060d18] px-2.5 py-2 text-xs"><span className="uppercase tracking-wider text-muted-foreground">{key}</span><span className="tabular-nums">{value !== null ? `${value.toFixed(1)} days` : "—"}</span></div>
            )) : <p className="text-xs text-muted-foreground">No resolved findings with timestamps yet.</p>}
            <p className="pt-1 text-[10px] leading-relaxed text-muted-foreground">{overview.mttr_days.definition}.</p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader><CardTitle>Data quality</CardTitle><CardDescription>{overview.data_quality.basis}</CardDescription></CardHeader>
        <CardContent className="grid gap-2 sm:grid-cols-3">
          {overview.data_quality.notes.map((note) => <p key={note} className="rounded border border-border bg-[#060d18] p-2.5 text-[11px] text-muted-foreground">{note}</p>)}
          {overview.data_quality.estimated_metrics.length ? <p className="text-[11px] text-amber-300">Estimated: {overview.data_quality.estimated_metrics.join(", ")}</p> : <p className="text-[11px] text-emerald-300">No estimated metrics in this view.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
