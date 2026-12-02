import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, Plus, Radar, RefreshCw, RotateCcw, Square, XCircle } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Asset, Assessment, Finding, Page, Report } from "@/lib/types";
import { formatDate, relativeTime, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { RiskBadge, SeverityBadge, StateBadge } from "@/components/badges";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Progress,
  Select,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  TBody,
  TD,
  TH,
  THead,
  TR,
} from "@/components/ui";

const PROFILES = ["passive", "baseline", "api_security", "sast", "sca", "mobile_static", "container"];
const ENGINE_HINTS: Record<string, string> = {
  http_passive: "Built-in passive HTTP and TLS checks",
  zap: "OWASP ZAP baseline (requires ZAP API)",
  openapi: "OpenAPI specification analysis",
  semgrep: "Semgrep static analysis (requires semgrep)",
  osv: "OSV dependency scanning (requires osv-scanner)",
  trivy: "Trivy image/filesystem scan (requires trivy)",
  mobsf: "MobSF mobile static analysis (requires MobSF API)",
};

export function AssessmentsPage() {
  const [params, setParams] = useSearchParams();
  const { can } = useAuth();
  const [state, setState] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState(params.get("new") === "1");
  const [assetId, setAssetId] = useState(params.get("asset_id") ?? "");
  const [profile, setProfile] = useState("passive");
  const [name, setName] = useState("");
  const [selectedEngines, setSelectedEngines] = useState<string[]>([]);
  const [scheduleHours, setScheduleHours] = useState("");
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const assets = useQuery({ queryKey: ["assets", "all-for-select"], queryFn: () => api.get<Page<Asset>>("/assets?size=100") });
  const scanners = useQuery({ queryKey: ["scanners"], queryFn: () => api.get<Record<string, unknown>[]>("/assessments/scanners") });
  const assessments = useQuery({
    queryKey: ["assessments", state, page],
    queryFn: () => api.get<Page<Assessment>>(`/assessments${queryString({ state, page, size: 20 })}`),
    refetchInterval: 5000,
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Assessment>("/assessments", {
        asset_id: assetId,
        profile,
        name: name || undefined,
        engines: selectedEngines,
        schedule: scheduleHours ? { interval_hours: Number(scheduleHours) } : null,
      }),
    onSuccess: (assessment) => {
      setOpen(false);
      setParams(new URLSearchParams());
      void queryClient.invalidateQueries({ queryKey: ["assessments"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      toast.success(assessment.state === "authorization_required" ? "Assessment created — approval required" : "Assessment queued");
      navigate(`/assessments/${assessment.id}`);
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not create assessment"),
  });

  useEffect(() => {
    if (params.get("new") === "1") setOpen(true);
  }, [params]);

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Testing operations"
        title="Assessments"
        description="Every scan runs with the engines, scope and limits recorded on the assessment. Results are never simulated."
        actions={can("assessments:create") ? <Button size="sm" onClick={() => setOpen(true)}><Plus className="h-3.5 w-3.5" /> New assessment</Button> : undefined}
      />

      <Card>
        <CardContent className="flex flex-wrap gap-2">
          <Select value={state} onChange={(event) => { setState(event.target.value); setPage(1); }} className="w-52" aria-label="Filter by state">
            <option value="">All states</option>
            {["pending", "authorization_required", "queued", "running", "completed", "failed", "cancelled"].map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
          </Select>
          <Button variant="ghost" size="sm" onClick={() => void assessments.refetch()} loading={assessments.isFetching}><RefreshCw className="h-3.5 w-3.5" /> Refresh</Button>
        </CardContent>
        {assessments.isLoading ? <PageLoader message="Loading assessments" /> : null}
        {assessments.error ? <PageError error={assessments.error} /> : null}
        {assessments.data?.items.length === 0 ? (
          <EmptyState icon={<Radar className="h-5 w-5" />} title="No assessments" description="Pick a registered asset and run a passive baseline, or request authorization for active checks." action={can("assessments:create") ? <Button size="sm" variant="outline" onClick={() => setOpen(true)}>Create assessment</Button> : undefined} />
        ) : null}
        {assessments.data?.items.length ? (
          <Table>
            <THead><TR><TH>Assessment</TH><TH>Asset</TH><TH>State</TH><TH>Progress</TH><TH>Engines</TH><TH>Findings</TH><TH>Created</TH></TR></THead>
            <TBody>{assessments.data.items.map((assessment) => (
              <TR key={assessment.id}>
                <TD><Link to={`/assessments/${assessment.id}`} className="text-[13px] font-medium no-underline hover:text-primary">{assessment.name}</Link><span className="block text-[10px] text-muted-foreground">{titleCase(assessment.profile)}</span></TD>
                <TD><Link to={`/assets/${assessment.asset_id}`} className="text-[11px] text-muted no-underline hover:text-primary">{assessment.asset_name ?? "Asset"}</Link></TD>
                <TD><StateBadge state={assessment.state} /></TD>
                <TD className="w-28"><Progress value={assessment.progress} /><span className="mt-1 block text-[9px] text-muted-foreground">{assessment.progress}%</span></TD>
                <TD><span className="text-[10px] text-muted">{assessment.engines.join(", ")}</span></TD>
                <TD><span className="text-[10px] text-muted">{Object.entries(assessment.finding_counts).map(([severity, count]) => `${count} ${severity[0]}`).join(" · ") || "—"}</span></TD>
                <TD><span className="text-[10px] text-muted-foreground" title={formatDate(assessment.created_at)}>{relativeTime(assessment.created_at)}</span></TD>
              </TR>
            ))}</TBody>
          </Table>
        ) : null}
      </Card>

      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="New assessment"
        description="Passive checks run on a verified asset; active profiles require an approved authorization scope."
        wide
        footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button disabled={!assetId} loading={create.isPending} onClick={() => create.mutate()}>Create assessment</Button></>}
      >
        <div className="space-y-3">
          <Field label="Asset" required>
            <Select value={assetId} onChange={(event) => setAssetId(event.target.value)}>
              <option value="">Select an asset</option>
              {assets.data?.items.map((asset) => (
                <option key={asset.id} value={asset.id}>{asset.name} · {asset.type} · {asset.verification_status}</option>
              ))}
            </Select>
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Profile">
              <Select value={profile} onChange={(event) => setProfile(event.target.value)}>
                {PROFILES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
              </Select>
            </Field>
            <Field label="Name" hint="Defaults to asset and profile."><Input value={name} onChange={(event) => setName(event.target.value)} placeholder="Pre-release baseline" /></Field>
          </div>
          <Field label="Repeat schedule" hint="Optional. Leave blank for a one-off run.">
            <Select value={scheduleHours} onChange={(event) => setScheduleHours(event.target.value)}>
              <option value="">One-off</option>
              <option value="24">Daily (24h)</option>
              <option value="168">Weekly (168h)</option>
              <option value="720">Monthly (720h)</option>
            </Select>
          </Field>
          <div>
            <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground">Engines</p>
            <p className="mb-2 text-[11px] text-muted-foreground">Leave all unchecked to let VulnX choose compatible engines for the profile.</p>
            <div className="grid gap-1.5 sm:grid-cols-2">
              {(scanners.data ?? []).map((scanner) => {
                const engine = String(scanner.engine ?? scanner.name ?? "");
                return (
                  <label key={engine} className="flex items-start gap-2 rounded-md border border-border bg-[#060d18] p-2.5 text-xs">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={selectedEngines.includes(engine)}
                      onChange={(event) => setSelectedEngines(event.target.checked ? [...selectedEngines, engine] : selectedEngines.filter((item) => item !== engine))}
                    />
                    <span>
                      <span className="block font-medium">{engine}</span>
                      <span className="block text-[10px] text-muted-foreground">{ENGINE_HINTS[engine] ?? "Scanner adapter"}</span>
                    </span>
                  </label>
                );
              })}
              {!scanners.data?.length ? <p className="text-[11px] text-muted-foreground">Engine catalog unavailable; defaults will be used.</p> : null}
            </div>
          </div>
        </div>
      </Dialog>
    </div>
  );
}

export function AssessmentDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const [tab, setTab] = useState("overview");
  const [reportFormat, setReportFormat] = useState("pdf");

  const assessment = useQuery({
    queryKey: ["assessment", id],
    queryFn: () => api.get<Assessment>(`/assessments/${id}`),
    refetchInterval: (query) => {
      const state = query.state.data?.state;
      return state === "running" || state === "queued" || state === "pending" ? 3000 : false;
    },
  });
  const findings = useQuery({ queryKey: ["assessment", id, "findings"], queryFn: () => api.get<Page<Finding>>(`/findings${queryString({ assessment_id: id, size: 100 })}`) });
  const reports = useQuery({ queryKey: ["assessment", id, "reports"], queryFn: () => api.get<Page<Report>>(`/reports${queryString({ assessment_id: id })}`) });

  useEffect(() => {
    if (!assessment.data) return;
    const active = ["running", "queued", "pending"].includes(assessment.data.state);
    if (!active) return;
    let source: EventSource | null = null;
    let cancelled = false;
    (async () => {
      try {
        const ticket = await api.post<{ ticket: string }>("/auth/sse-ticket");
        if (cancelled) return;
        source = new EventSource(`/api/v1/assessments/${id}/stream?ticket=${encodeURIComponent(ticket.ticket)}`);
        source.addEventListener("progress", () => {
          void queryClient.invalidateQueries({ queryKey: ["assessment", id] });
        });
        source.addEventListener("done", () => {
          source?.close();
          void queryClient.invalidateQueries({ queryKey: ["assessment", id] });
          void queryClient.invalidateQueries({ queryKey: ["assessment", id, "findings"] });
        });
        source.onerror = () => source?.close();
      } catch {
        /* polling remains active */
      }
    })();
    return () => {
      cancelled = true;
      source?.close();
    };
  }, [assessment.data?.state, id, queryClient]);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["assessment", id] });
    void queryClient.invalidateQueries({ queryKey: ["assessments"] });
    void queryClient.invalidateQueries({ queryKey: ["assessment", id, "findings"] });
    void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
  };

  const cancel = useMutation({
    mutationFn: () => api.del(`/assessments/${id}`),
    onSuccess: () => { toast.success("Assessment cancelled"); invalidate(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not cancel"),
  });
  const retry = useMutation({
    mutationFn: () => api.post(`/assessments/${id}/retry`),
    onSuccess: () => { toast.success("Assessment re-queued"); invalidate(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not retry"),
  });
  const start = useMutation({
    mutationFn: () => api.post(`/assessments/${id}/start`),
    onSuccess: () => { toast.success("Assessment started"); invalidate(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not start"),
  });
  const createReport = useMutation({
    mutationFn: () => api.post<Report>("/reports", { assessment_id: id, format: reportFormat }),
    onSuccess: () => {
      toast.success("Report generated");
      void queryClient.invalidateQueries({ queryKey: ["assessment", id, "reports"] });
      void queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not generate report"),
  });

  if (assessment.isLoading) return <PageLoader message="Loading assessment" />;
  if (assessment.error || !assessment.data) return <PageError error={assessment.error} />;
  const data = assessment.data;
  const counts = data.finding_counts ?? {};

  return (
    <div className="space-y-5">
      <button onClick={() => navigate(-1)} className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="h-3.5 w-3.5" /> Assessments</button>
      <PageHeader
        eyebrow={`${titleCase(data.profile)} · attempt ${data.attempt}`}
        title={data.name}
        description={data.asset_name ? `Asset: ${data.asset_name}` : undefined}
        actions={
          <>
            <StateBadge state={data.state} />
            {data.state === "authorization_required" && can("assessments:control") ? <Button size="sm" onClick={() => start.mutate()} loading={start.isPending}>Start now authorized</Button> : null}
            {["failed", "cancelled"].includes(data.state) && can("assessments:control") ? <Button size="sm" variant="secondary" onClick={() => retry.mutate()} loading={retry.isPending}><RotateCcw className="h-3.5 w-3.5" /> Retry</Button> : null}
            {["queued", "running", "pending", "authorization_required"].includes(data.state) && can("assessments:control") ? <Button size="sm" variant="outline" onClick={() => cancel.mutate()} loading={cancel.isPending}><Square className="h-3.5 w-3.5" /> Cancel</Button> : null}
          </>
        }
      />

      {data.state === "authorization_required" ? (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4">
          <p className="flex items-center gap-2 text-xs font-medium text-amber-300"><XCircle className="h-4 w-4" /> Authorization required</p>
          <p className="mt-1 text-xs text-muted">{data.error_message ?? "An approved testing authorization with a matching scope is required before this run can start."}</p>
          <Link to={`/assets/${data.asset_id}`} className="mt-2 inline-block text-[11px] text-primary no-underline hover:underline">Open asset authorization panel →</Link>
        </div>
      ) : null}
      {data.error_code && data.state === "failed" ? (
        <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-4">
          <p className="text-xs font-medium text-red-300">Run failed · {data.error_code}</p>
          <p className="mt-1 text-xs text-muted">{data.error_message ?? "The engine reported an error."}</p>
        </div>
      ) : null}

      <Card>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-muted">Progress {data.progress}%</span>
            <span className="text-muted-foreground">{data.started_at ? `Started ${formatDate(data.started_at)}` : "Not started"}{data.finished_at ? ` · Finished ${formatDate(data.finished_at)}` : ""}</span>
          </div>
          <Progress value={data.progress} tone={data.state === "failed" ? "danger" : data.state === "completed" ? "success" : "default"} />
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {["critical", "high", "medium", "low", "info"].map((severity) => (
              <div key={severity} className="rounded-md border border-border bg-[#060d18] px-2.5 py-2">
                <p className="text-[9px] uppercase tracking-wider text-muted-foreground">{severity}</p>
                <p className="text-lg font-semibold tabular-nums" style={{ color: severity === "critical" ? "#f87171" : severity === "high" ? "#fb923c" : severity === "medium" ? "#fbbf24" : severity === "low" ? "#38bdf8" : "#94a3b8" }}>{counts[severity] ?? 0}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
        <div className="space-y-4">
          <Tabs value={tab} onValueChange={setTab}>
            <TabsList><TabsTrigger value="overview">Engines</TabsTrigger><TabsTrigger value="findings">Findings ({findings.data?.total ?? 0})</TabsTrigger><TabsTrigger value="reports">Reports</TabsTrigger></TabsList>
            <TabsContent value="overview">
              <Card>
                <CardHeader><CardTitle>Scan jobs</CardTitle><CardDescription>Each engine records its own state, progress and sanitized error.</CardDescription></CardHeader>
                {data.jobs.length ? (
                  <div className="divide-y divide-border/60">
                    {data.jobs.map((job) => (
                      <div key={job.id} className="px-5 py-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-medium">{job.engine}</span>
                          <StateBadge state={job.state} />
                        </div>
                        <Progress value={job.progress} className="mt-2" />
                        <div className="mt-1 flex flex-wrap justify-between gap-2 text-[10px] text-muted-foreground">
                          <span>{job.progress}% · attempt {job.attempt}</span>
                          <span>{job.started_at ? formatDate(job.started_at) : "Waiting"}</span>
                        </div>
                        {job.error_message ? <p className="mt-1.5 rounded border border-red-500/20 bg-red-500/5 p-2 text-[10px] text-red-300">{job.error_code}: {job.error_message}</p> : null}
                        {job.stats && Object.keys(job.stats).length ? <p className="mt-1 font-mono text-[9px] text-muted-foreground">{JSON.stringify(job.stats)}</p> : null}
                      </div>
                    ))}
                  </div>
                ) : <EmptyState title="No jobs" description="Scan jobs are created when the assessment is created." icon={<Radar className="h-5 w-5" />} />}
              </Card>
            </TabsContent>
            <TabsContent value="findings">
              <Card>
                {findings.data?.items.length ? (
                  <Table>
                    <THead><TR><TH>Finding</TH><TH>Severity</TH><TH>Status</TH><TH>Priority</TH></TR></THead>
                    <TBody>{findings.data.items.map((finding) => (
                      <TR key={finding.id}>
                        <TD><Link to={`/findings/${finding.id}`} className="text-xs no-underline hover:text-primary">{finding.title}</Link><span className="block text-[10px] text-muted-foreground">{finding.cwe_id ?? finding.category}</span></TD>
                        <TD><SeverityBadge severity={finding.severity} /></TD>
                        <TD><span className="text-[10px] text-muted">{titleCase(finding.status)}</span></TD>
                        <TD><RiskBadge priority={finding.risk_priority} score={finding.risk_score} /></TD>
                      </TR>
                    ))}</TBody>
                  </Table>
                ) : <EmptyState title="No findings recorded" description="This can mean no checks matched, checks are still running, or the engine found nothing. It is not proof of security." icon={<Radar className="h-5 w-5" />} />}
              </Card>
            </TabsContent>
            <TabsContent value="reports">
              <Card>
                <CardHeader><CardTitle>Reports</CardTitle><CardDescription>PDF, CSV and JSON include scope, engines, findings, evidence references and limitations.</CardDescription></CardHeader>
                <CardContent className="space-y-3">
                  {can("reports:generate") ? (
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="Format">
                        <Select value={reportFormat} onChange={(event) => setReportFormat(event.target.value)} className="w-28">
                          {["pdf", "csv", "json"].map((format) => <option key={format} value={format}>{format.toUpperCase()}</option>)}
                        </Select>
                      </Field>
                      <Button size="sm" onClick={() => createReport.mutate()} loading={createReport.isPending}>Generate report</Button>
                    </div>
                  ) : null}
                  {reports.data?.items.length ? (
                    <div className="space-y-2">
                      {reports.data.items.map((report) => (
                        <div key={report.id} className="flex items-center justify-between rounded border border-border bg-[#060d18] px-2.5 py-2 text-[11px]">
                          <div>
                            <p className="font-medium">{report.filename}</p>
                            <p className="text-[9px] text-muted-foreground">{report.format.toUpperCase()} · {formatDate(report.created_at)} · {report.state}</p>
                          </div>
                          <Button size="sm" variant="ghost" onClick={() => void api.download(`/reports/${report.id}/download`, report.filename)}><Download className="h-3.5 w-3.5" /> Download</Button>
                        </div>
                      ))}
                    </div>
                  ) : <p className="text-xs text-muted-foreground">No reports generated for this assessment.</p>}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        <Card>
          <CardHeader><CardTitle>Run details</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-xs">
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Asset</span><Link to={`/assets/${data.asset_id}`} className="text-primary no-underline hover:underline">{data.asset_name}</Link></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Project</span><span>{data.project_name ?? "—"}</span></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Profile</span><span>{titleCase(data.profile)}</span></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Engines</span><span className="text-right">{data.engines.join(", ")}</span></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Created</span><span>{formatDate(data.created_at)}</span></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Queued</span><span>{data.queued_at ? formatDate(data.queued_at) : "—"}</span></p>
            <p className="flex justify-between gap-2"><span className="text-muted-foreground">Finished</span><span>{data.finished_at ? formatDate(data.finished_at) : "—"}</span></p>
            <div className="border-t border-border pt-2">
              <p className="text-[10px] leading-relaxed text-muted-foreground">A completed assessment reflects only the checks that ran. It is not a guarantee that the application is secure.</p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
