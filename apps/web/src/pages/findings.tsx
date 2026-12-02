import { useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  FlaskConical,
  History,
  MessageSquare,
  Plus,
  Search,
  ShieldAlert,
  Sparkles,
  Upload,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Comment, Evidence, Finding, FindingEvent, Page, Remediation, RiskEntry } from "@/lib/types";
import { cn, formatDate, relativeTime, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { RiskBadge, SeverityBadge, StatusBadge } from "@/components/badges";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Code,
  Dialog,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Select,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
} from "@/components/ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["new", "under_review", "confirmed", "false_positive", "assigned", "in_progress", "fixed", "retest_required", "resolved", "accepted_risk"];
const PAGE_SIZE = 25;

export function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const [term, setTerm] = useState(params.get("q") ?? "");
  const page = Number(params.get("page") ?? "1") || 1;
  const filters = {
    q: params.get("q") ?? "",
    severity: params.get("severity") ?? "",
    status: params.get("status") ?? "",
    engine: params.get("engine") ?? "",
    asset_id: params.get("asset_id") ?? "",
    project_id: params.get("project_id") ?? "",
    open_only: params.get("open_only") === "1",
  };

  const query = useQuery({
    queryKey: ["findings", filters, page],
    queryFn: () =>
      api.get<Page<Finding>>(
        `/findings${queryString({ ...filters, open_only: filters.open_only, page, size: PAGE_SIZE, sort: "risk", order: "desc" })}`,
      ),
  });

  const update = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    Object.entries(patch).forEach(([key, value]) => {
      if (value === null || value === "") next.delete(key);
      else next.set(key, value);
    });
    if (!("page" in patch)) next.delete("page");
    setParams(next);
  };

  const totalPages = Math.max(1, Math.ceil((query.data?.total ?? 0) / PAGE_SIZE));

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Unified vulnerability management"
        title="Vulnerabilities"
        description="All findings from every engine, deduplicated by structural fingerprint and prioritized with contextual risk."
        actions={
          <Link to="/assessments?new=1">
            <Button size="sm"><Plus className="h-3.5 w-3.5" /> New assessment</Button>
          </Link>
        }
      />

      <Card>
        <CardContent className="space-y-3">
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              update({ q: term });
            }}
          >
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden />
              <Input value={term} onChange={(event) => setTerm(event.target.value)} placeholder="Search title, location or CWE" className="pl-8" aria-label="Search vulnerabilities" />
            </div>
            <Select value={filters.severity} onChange={(event) => update({ severity: event.target.value })} aria-label="Filter by severity" className="w-36">
              <option value="">All severities</option>
              {SEVERITIES.map((severity) => <option key={severity} value={severity}>{titleCase(severity)}</option>)}
            </Select>
            <Select value={filters.status} onChange={(event) => update({ status: event.target.value })} aria-label="Filter by status" className="w-40">
              <option value="">All statuses</option>
              {STATUSES.map((status) => <option key={status} value={status}>{titleCase(status)}</option>)}
            </Select>
            <Select value={filters.engine} onChange={(event) => update({ engine: event.target.value })} aria-label="Filter by engine" className="w-36">
              <option value="">All engines</option>
              {["http_passive", "zap", "openapi", "semgrep", "osv", "trivy", "mobsf"].map((engine) => <option key={engine} value={engine}>{engine}</option>)}
            </Select>
            <label className="flex h-9 items-center gap-2 rounded-md border border-border px-2.5 text-xs text-muted">
              <input type="checkbox" checked={filters.open_only} onChange={(event) => update({ open_only: event.target.checked ? "1" : null })} />
              Open only
            </label>
            <Button type="submit" variant="secondary" size="sm">Apply</Button>
            {Object.values(filters).some(Boolean) || filters.open_only ? (
              <Button type="button" variant="ghost" size="sm" onClick={() => { setTerm(""); setParams(new URLSearchParams()); }}>Reset</Button>
            ) : null}
          </form>
        </CardContent>
        {query.isLoading ? <PageLoader message="Loading findings" /> : null}
        {query.error ? <PageError error={query.error} /> : null}
        {query.data && query.data.items.length === 0 ? (
          <EmptyState
            icon={<FileSearch className="h-5 w-5" />}
            title="No findings match these filters"
            description="Findings only appear after an assessment has run against a verified, authorized asset."
          />
        ) : null}
        {query.data && query.data.items.length > 0 ? (
          <>
            <Table>
              <THead>
                <TR>
                  <TH>Finding</TH>
                  <TH>Severity</TH>
                  <TH>Risk</TH>
                  <TH>Status</TH>
                  <TH>Asset</TH>
                  <TH>Engine</TH>
                  <TH>Last seen</TH>
                </TR>
              </THead>
              <TBody>
                {query.data.items.map((finding) => (
                  <TR key={finding.id}>
                    <TD className="max-w-[380px]">
                      <Link to={`/findings/${finding.id}`} className="line-clamp-1 text-[13px] font-medium no-underline hover:text-primary">{finding.title}</Link>
                      <span className="mt-0.5 flex flex-wrap gap-2 text-[10px] text-muted-foreground">
                        {finding.cwe_id ? <span className="font-mono">{finding.cwe_id}</span> : null}
                        {finding.location ? <span className="max-w-[260px] truncate font-mono">{finding.location}</span> : null}
                      </span>
                    </TD>
                    <TD><SeverityBadge severity={finding.severity} /></TD>
                    <TD><RiskBadge priority={finding.risk_priority} score={finding.risk_score} /></TD>
                    <TD><StatusBadge status={finding.status} /></TD>
                    <TD>
                      <Link to={`/assets/${finding.asset_id}`} className="text-[11px] text-muted no-underline hover:text-primary">{finding.asset_name ?? "Asset"}</Link>
                    </TD>
                    <TD><span className="text-[10px] text-muted-foreground">{finding.engine}</span></TD>
                    <TD><span className="text-[10px] text-muted-foreground" title={formatDate(finding.last_seen_at)}>{relativeTime(finding.last_seen_at)}</span></TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-[11px] text-muted-foreground">
              <span>{query.data.total} findings · page {page} of {totalPages}</span>
              <div className="flex gap-1">
                <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => update({ page: String(page - 1) })}>
                  <ChevronLeft className="h-3.5 w-3.5" /> Previous
                </Button>
                <Button size="sm" variant="ghost" disabled={page >= totalPages} onClick={() => update({ page: String(page + 1) })}>
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </>
        ) : null}
      </Card>
    </div>
  );
}

function Info({ label, children, mono }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div>
      <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</dt>
      <dd className={cn("mt-0.5 text-xs text-foreground", mono && "font-mono break-all")}>{children ?? "—"}</dd>
    </div>
  );
}

export function FindingDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { can, user } = useAuth();
  const [tab, setTab] = useState("overview");

  const finding = useQuery({ queryKey: ["finding", id], queryFn: () => api.get<Finding>(`/findings/${id}`) });
  const events = useQuery({ queryKey: ["finding", id, "events"], queryFn: () => api.get<FindingEvent[]>(`/findings/${id}/events`) });
  const comments = useQuery({ queryKey: ["finding", id, "comments"], queryFn: () => api.get<Comment[]>(`/findings/${id}/comments`) });
  const evidence = useQuery({ queryKey: ["finding", id, "evidence"], queryFn: () => api.get<Evidence[]>(`/findings/${id}/evidence`) });
  const remediation = useQuery({
    queryKey: ["finding", id, "remediation"],
    queryFn: () => api.get<Remediation[]>(`/findings/${id}/remediation`),
    enabled: can("remediation:read"),
  });
  const risk = useQuery({ queryKey: ["finding", id, "risk"], queryFn: () => api.get<RiskEntry[]>(`/findings/${id}/risk`) });
  const similar = useQuery({
    queryKey: ["finding", id, "similar"],
    queryFn: () => api.get<{ grouped_not_merged: boolean; explanation: string; items: { id: string; title: string; severity: string; status: string; location: string | null }[] }>(`/findings/${id}/similar`),
  });
  const users = useQuery({
    queryKey: ["users"],
    queryFn: () => api.get<{ id: string; full_name: string; email: string; role: string }[]>("/users"),
    enabled: can("members:read"),
  });

  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [assignee, setAssignee] = useState("");
  const [dueDate, setDueDate] = useState("");
  const [note, setNote] = useState("");
  const [comment, setComment] = useState("");
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [evidenceKind, setEvidenceKind] = useState("tool_output");
  const [evidenceContent, setEvidenceContent] = useState("");
  const [remediationContext, setRemediationContext] = useState("");

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["finding", id] });
    void queryClient.invalidateQueries({ queryKey: ["findings"] });
    void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
  };

  const triage = useMutation({
    mutationFn: () =>
      api.patch(`/findings/${id}`, {
        status: status || undefined,
        severity: severity || undefined,
        assigned_to: assignee === "me" ? user?.id : assignee || undefined,
        due_date: dueDate ? new Date(dueDate).toISOString() : undefined,
        note: note || undefined,
      }),
    onSuccess: () => {
      toast.success("Finding updated");
      setNote("");
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update finding"),
  });

  const addComment = useMutation({
    mutationFn: () => api.post(`/findings/${id}/comments`, { body: comment }),
    onSuccess: () => {
      setComment("");
      void queryClient.invalidateQueries({ queryKey: ["finding", id, "comments"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not add comment"),
  });

  const addEvidence = useMutation({
    mutationFn: () => api.post(`/findings/${id}/evidence`, { kind: evidenceKind, content: evidenceContent }),
    onSuccess: () => {
      setEvidenceOpen(false);
      setEvidenceContent("");
      toast.success("Evidence appended");
      void queryClient.invalidateQueries({ queryKey: ["finding", id, "evidence"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not add evidence"),
  });

  const generateRemediation = useMutation({
    mutationFn: () => api.post(`/findings/${id}/remediation`, { additional_context: remediationContext || undefined }),
    onSuccess: () => {
      setRemediationContext("");
      toast.success("Remediation draft generated");
      void queryClient.invalidateQueries({ queryKey: ["finding", id, "remediation"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not generate remediation"),
  });

  const decide = useMutation({
    mutationFn: ({ remediationId, approve }: { remediationId: string; approve: boolean }) =>
      api.post(`/findings/${id}/remediation/${remediationId}/decision`, { approve }),
    onSuccess: () => {
      toast.success("Remediation decision recorded");
      void queryClient.invalidateQueries({ queryKey: ["finding", id, "remediation"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not record decision"),
  });

  const retest = useMutation({
    mutationFn: () => api.post<{ id: string }>(`/findings/${id}/retest`),
    onSuccess: (result) => {
      toast.success("Retest queued");
      if (result?.id) navigate(`/assessments/${result.id}`);
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not queue retest"),
  });

  if (finding.isLoading) return <PageLoader message="Loading finding" />;
  if (finding.error || !finding.data) return <PageError error={finding.error} />;
  const data = finding.data;
  const latestRisk = risk.data?.[0];

  return (
    <div className="space-y-5">
      <button onClick={() => navigate(-1)} className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="h-3.5 w-3.5" /> Back
      </button>
      <PageHeader
        eyebrow={`${data.engine} · ${titleCase(data.category)}`}
        title={data.title}
        description={data.asset_name ? `${data.asset_name}${data.location ? ` · ${data.location}` : ""}` : undefined}
        actions={
          <>
            <Link to={`/assistant?finding_id=${data.id}`}><Button variant="outline" size="sm"><Bot className="h-3.5 w-3.5" /> Ask AI</Button></Link>
            {can("assessments:create") ? (
              <Button size="sm" variant="secondary" onClick={() => retest.mutate()} loading={retest.isPending}>
                <FlaskConical className="h-3.5 w-3.5" /> Retest
              </Button>
            ) : null}
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={data.severity} />
        <StatusBadge status={data.status} />
        <RiskBadge priority={data.risk_priority} score={data.risk_score} />
        {data.original_severity ? <span className="text-[10px] text-muted-foreground">Scanner severity: {data.original_severity}</span> : null}
        {data.cwe_id ? <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted">{data.cwe_id}</span> : null}
        {data.owasp_category ? <span className="rounded border border-border px-1.5 py-0.5 text-[10px] text-muted">{data.owasp_category}</span> : null}
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
        <div className="space-y-4">
          <Tabs value={tab} onValueChange={setTab}>
            <TabsList>
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="evidence">Evidence ({evidence.data?.length ?? 0})</TabsTrigger>
              {can("remediation:read") ? <TabsTrigger value="remediation">Remediation</TabsTrigger> : null}
              <TabsTrigger value="discussion">Discussion ({comments.data?.length ?? 0})</TabsTrigger>
              <TabsTrigger value="history">History</TabsTrigger>
            </TabsList>

            <TabsContent value="overview">
              <Card>
                <CardHeader>
                  <CardTitle>What was observed</CardTitle>
                  <CardDescription>Scanner description is preserved verbatim (secrets redacted).</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-muted">{data.description}</p>
                  {data.evidence_summary ? (
                    <div>
                      <p className="mb-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">Evidence summary</p>
                      <Code>{data.evidence_summary}</Code>
                    </div>
                  ) : null}
                  <dl className="grid grid-cols-2 gap-3 rounded-md border border-border bg-[#060d18] p-3 sm:grid-cols-3">
                    <Info label="CVSS score">{data.cvss_score ?? "Not provided"}</Info>
                    <Info label="CVSS vector" mono>{data.cvss_vector ?? "—"}</Info>
                    <Info label="Confidence">{Math.round(data.confidence * 100)}%</Info>
                    <Info label="Location" mono>{data.location ?? "—"}</Info>
                    <Info label="Lines">{data.line_start ? `${data.line_start}${data.line_end ? `–${data.line_end}` : ""}` : "—"}</Info>
                    <Info label="Parameter" mono>{data.parameter ?? "—"}</Info>
                    <Info label="First seen">{formatDate(data.first_seen_at)}</Info>
                    <Info label="Last seen">{formatDate(data.last_seen_at)}</Info>
                    <Info label="Resolved">{data.resolved_at ? formatDate(data.resolved_at) : "—"}</Info>
                  </dl>
                  {data.cvss_score !== null ? (
                    <p className="text-[10px] text-muted-foreground">CVSS is the scanner-provided base score. VulnX contextual priority is a separate, clearly non-CVSS measure.</p>
                  ) : null}
                  {data.remediation_hint ? (
                    <div>
                      <p className="mb-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">Scanner remediation hint</p>
                      <p className="whitespace-pre-wrap text-xs text-muted">{data.remediation_hint}</p>
                    </div>
                  ) : null}
                </CardContent>
              </Card>

              <Card className="mt-4">
                <CardHeader>
                  <CardTitle>Contextual risk</CardTitle>
                  <CardDescription>{latestRisk?.explanation ?? data.risk_explanation ?? "Risk is calculated when the finding is created and retriaged."}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex items-center gap-4">
                    <div className="flex h-16 w-16 flex-col items-center justify-center rounded-full border-2 border-primary/40 bg-primary/5">
                      <span className="text-lg font-semibold tabular-nums">{Math.round(data.risk_score)}</span>
                      <span className="text-[8px] uppercase tracking-wider text-muted-foreground">/ 100</span>
                    </div>
                    <div className="text-xs text-muted">
                      <p className="font-medium text-foreground">{titleCase(data.risk_priority)} priority</p>
                      <p className="mt-1 max-w-lg leading-relaxed">{latestRisk?.explanation ?? "Factors include severity, asset exposure, criticality and confidence."}</p>
                      <p className="mt-1 text-[10px] text-muted-foreground">Not an official CVSS score.</p>
                    </div>
                  </div>
                  {latestRisk?.factors ? (
                    <dl className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-3">
                      {Object.entries(latestRisk.factors).map(([factor, value]) => (
                        <div key={factor} className="rounded border border-border bg-[#060d18] px-2 py-1.5">
                          <dt className="text-[9px] uppercase tracking-wider text-muted-foreground">{titleCase(factor)}</dt>
                          <dd className="mt-0.5 text-foreground">{typeof value === "object" ? JSON.stringify(value) : String(value)}</dd>
                        </div>
                      ))}
                    </dl>
                  ) : null}
                </CardContent>
              </Card>

              {similar.data?.items.length ? (
                <Card className="mt-4">
                  <CardHeader>
                    <CardTitle>Related findings</CardTitle>
                    <CardDescription>{similar.data.explanation}</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-2">
                    {similar.data.items.slice(0, 8).map((item) => (
                      <Link key={item.id} to={`/findings/${item.id}`} className="flex items-center justify-between gap-2 rounded border border-border bg-[#060d18] px-2.5 py-2 text-xs no-underline hover:border-primary/40">
                        <span className="line-clamp-1">{item.title}</span>
                        <SeasonBadge severity={item.severity} />
                      </Link>
                    ))}
                  </CardContent>
                </Card>
              ) : null}
            </TabsContent>

            <TabsContent value="evidence">
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <div>
                    <CardTitle>Evidence</CardTitle>
                    <CardDescription>Append-only. Redaction and checksums are computed server-side; history cannot be erased by changing status.</CardDescription>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => setEvidenceOpen(true)}><Upload className="h-3.5 w-3.5" /> Add note</Button>
                </CardHeader>
                <CardContent className="space-y-3">
                  {evidence.data?.length === 0 ? <EmptyState title="No evidence stored" description="Scanner evidence and analyst notes appear here." icon={<ShieldAlert className="h-5 w-5" />} /> : null}
                  {evidence.data?.map((item) => (
                    <div key={item.id} className="rounded-md border border-border bg-[#060d18] p-3">
                      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[10px] text-muted-foreground">
                        <span className="flex items-center gap-2">
                          <span className="rounded border border-border px-1.5 py-0.5 uppercase tracking-wide">{titleCase(item.kind)}</span>
                          {item.redacted ? <span className="text-amber-300">Redacted</span> : null}
                        </span>
                        <span>{formatDate(item.created_at)}</span>
                      </div>
                      <Code>{item.content}</Code>
                      <p className="mt-2 break-all font-mono text-[9px] text-muted-foreground/70">sha256 {item.checksum}</p>
                    </div>
                  ))}
                </CardContent>
              </Card>
            </TabsContent>

            {can("remediation:read") ? (
              <TabsContent value="remediation">
                <Card>
                  <CardHeader>
                    <CardTitle>AI remediation advisor</CardTitle>
                    <CardDescription>Drafts require developer review. VulnX never merges or deploys generated code.</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {can("remediation:propose") ? (
                      <div className="space-y-2">
                        <Textarea
                          placeholder="Optional context: framework, constraints, existing mitigations…"
                          value={remediationContext}
                          onChange={(event) => setRemediationContext(event.target.value)}
                        />
                        <Button size="sm" onClick={() => generateRemediation.mutate()} loading={generateRemediation.isPending}>
                          <Sparkles className="h-3.5 w-3.5" /> Generate remediation draft
                        </Button>
                      </div>
                    ) : null}
                    {remediation.data?.length === 0 ? (
                      <EmptyState title="No remediation drafted" description="Generate an evidence-grounded draft, then have a developer approve it." icon={<Sparkles className="h-5 w-5" />} />
                    ) : null}
                    {remediation.data?.map((item) => (
                      <div key={item.id} className="space-y-3 rounded-md border border-border bg-[#060d18] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <StatusBadge status={item.status} />
                          <span className="text-[10px] text-muted-foreground">
                            {item.ai_generated ? `${item.provider ?? "AI"}${item.model ? ` · ${item.model}` : ""}` : "Analyst-authored"} · {formatDate(item.created_at)}
                          </span>
                        </div>
                        <section>
                          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Root cause</h4>
                          <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-muted">{item.root_cause}</p>
                        </section>
                        <section>
                          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Guidance</h4>
                          <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-muted">{item.guidance}</p>
                        </section>
                        {item.code_example ? <Code>{item.code_example}</Code> : null}
                        {item.regression_tests ? (
                          <section>
                            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Regression tests</h4>
                            <p className="mt-1 whitespace-pre-wrap text-xs text-muted">{item.regression_tests}</p>
                          </section>
                        ) : null}
                        {item.checklist.length ? (
                          <ul className="list-inside list-disc space-y-1 text-xs text-muted">
                            {item.checklist.map((step) => <li key={step}>{step}</li>)}
                          </ul>
                        ) : null}
                        {can("remediation:approve") && item.status !== "approved" ? (
                          <div className="flex gap-2">
                            <Button size="sm" variant="success" onClick={() => decide.mutate({ remediationId: item.id, approve: true })}>Approve for developer</Button>
                            <Button size="sm" variant="outline" onClick={() => decide.mutate({ remediationId: item.id, approve: false })}>Reject draft</Button>
                          </div>
                        ) : null}
                      </div>
                    ))}
                  </CardContent>
                </Card>
              </TabsContent>
            ) : null}

            <TabsContent value="discussion">
              <Card>
                <CardHeader>
                  <CardTitle>Discussion</CardTitle>
                  <CardDescription>Comments are attributed and retained with the finding.</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {comments.data?.map((item) => (
                    <div key={item.id} className="rounded-md border border-border bg-[#060d18] p-3">
                      <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                        <span className="font-medium text-muted">{item.author_name}</span>
                        <span>{relativeTime(item.created_at)}</span>
                      </div>
                      <p className="mt-1.5 whitespace-pre-wrap text-xs text-muted">{item.body}</p>
                    </div>
                  ))}
                  {comments.data?.length === 0 ? <p className="text-xs text-muted-foreground">No comments yet.</p> : null}
                  {can("findings:comment") ? (
                    <div className="space-y-2">
                      <Textarea value={comment} onChange={(event) => setComment(event.target.value)} placeholder="Add context for the developer or analyst…" />
                      <Button size="sm" disabled={!comment.trim()} loading={addComment.isPending} onClick={() => addComment.mutate()}>
                        <MessageSquare className="h-3.5 w-3.5" /> Comment
                      </Button>
                    </div>
                  ) : null}
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="history">
              <Card>
                <CardHeader>
                  <CardTitle>Triage history</CardTitle>
                  <CardDescription>Append-only events. Status changes never remove prior records.</CardDescription>
                </CardHeader>
                <CardContent>
                  <ol className="relative space-y-4 border-l border-border pl-4">
                    {events.data?.map((event) => (
                      <li key={event.id}>
                        <span className="absolute -left-1.5 mt-1.5 h-2.5 w-2.5 rounded-full border border-background bg-primary" aria-hidden />
                        <p className="text-xs font-medium">{titleCase(event.event_type)}</p>
                        <p className="text-[10px] text-muted-foreground">
                          {event.actor_name ?? "System"} · {formatDate(event.created_at)}
                          {event.from_value || event.to_value ? ` · ${event.from_value ?? "—"} → ${event.to_value ?? "—"}` : ""}
                        </p>
                        {event.note ? <p className="mt-1 text-[11px] text-muted">{event.note}</p> : null}
                      </li>
                    ))}
                  </ol>
                  {events.data?.length === 0 ? <p className="text-xs text-muted-foreground">No events recorded.</p> : null}
                  {risk.data?.length ? (
                    <div className="mt-5">
                      <h4 className="mb-2 flex items-center gap-1 text-[11px] uppercase tracking-wider text-muted-foreground"><History className="h-3 w-3" /> Risk history</h4>
                      <div className="space-y-1.5">
                        {risk.data.map((entry, index) => (
                          <div key={`${entry.calculated_at}-${index}`} className="flex items-center justify-between rounded border border-border bg-[#060d18] px-2 py-1.5 text-[11px]">
                            <span className="text-muted">{formatDate(entry.calculated_at)}</span>
                            <span className="flex items-center gap-2"><RiskBadge priority={entry.priority} score={entry.contextual_score} /></span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Triage</CardTitle>
              <CardDescription>{can("findings:triage") ? "Changes are recorded with your identity and a timestamp." : "Your role can view this finding but not change its state."}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <Field label="Status">
                <Select value={status} onChange={(event) => setStatus(event.target.value)}>
                  <option value="">Keep current ({titleCase(data.status)})</option>
                  {STATUSES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
                </Select>
              </Field>
              <Field label="Severity">
                <Select value={severity} onChange={(event) => setSeverity(event.target.value)}>
                  <option value="">Keep current ({data.severity})</option>
                  {SEVERITIES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
                </Select>
              </Field>
              <Field label="Assignee">
                <Select value={assignee} onChange={(event) => setAssignee(event.target.value)}>
                  <option value="">Unchanged</option>
                  <option value="me">Assign to me</option>
                  {users.data?.map((member) => <option key={member.id} value={member.id}>{member.full_name}</option>)}
                </Select>
              </Field>
              <Field label="Due date">
                <Input type="datetime-local" value={dueDate} onChange={(event) => setDueDate(event.target.value)} />
              </Field>
              <Field label="Triage note">
                <Textarea value={note} onChange={(event) => setNote(event.target.value)} placeholder="Explain the decision (recommended for false positives / accepted risk)" className="min-h-[70px]" />
              </Field>
              <Button
                className="w-full"
                size="sm"
                disabled={!can("findings:triage") || (!status && !severity && !assignee && !dueDate && !note)}
                loading={triage.isPending}
                onClick={() => triage.mutate()}
              >
                Save triage
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Asset &amp; source</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 text-xs">
              <Link to={`/assets/${data.asset_id}`} className="block text-primary no-underline hover:underline">{data.asset_name ?? data.asset_id}</Link>
              <p className="text-muted-foreground">{data.asset_type} · engine {data.engine}</p>
              {data.project_name ? <Link to={`/projects/${data.project_id}`} className="block text-muted no-underline hover:text-primary">Project: {data.project_name}</Link> : null}
              {data.assessment_id ? <Link to={`/assessments/${data.assessment_id}`} className="block text-muted no-underline hover:text-primary">Assessment: open run →</Link> : null}
              {data.assignee_name ? <p className="text-muted-foreground">Assigned to {data.assignee_name}</p> : null}
              {data.due_date ? <p className="text-muted-foreground">Due {formatDate(data.due_date)}</p> : null}
            </CardContent>
          </Card>
        </div>
      </div>

      <Dialog
        open={evidenceOpen}
        onOpenChange={setEvidenceOpen}
        title="Append evidence"
        description="Evidence is stored append-only. Known secrets are redacted by the server before storage."
        footer={
          <>
            <Button variant="ghost" onClick={() => setEvidenceOpen(false)}>Cancel</Button>
            <Button disabled={!evidenceContent.trim()} loading={addEvidence.isPending} onClick={() => addEvidence.mutate()}>Append evidence</Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Kind">
            <Select value={evidenceKind} onChange={(event) => setEvidenceKind(event.target.value)}>
              {["tool_output", "http_request", "http_response", "code_snippet", "attachment_note"].map((kind) => <option key={kind} value={kind}>{titleCase(kind)}</option>)}
            </Select>
          </Field>
          <Field label="Content">
            <Textarea value={evidenceContent} onChange={(event) => setEvidenceContent(event.target.value)} rows={10} className="font-mono text-xs" />
          </Field>
        </div>
      </Dialog>
    </div>
  );
}

function SeasonBadge({ severity }: { severity: string }) {
  return <SeverityBadge severity={severity} />;
}
