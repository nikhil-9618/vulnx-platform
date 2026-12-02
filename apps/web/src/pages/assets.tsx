import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Boxes,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  KeyRound,
  Plus,
  Radar,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Asset, AssetType, Assessment, Authorization, Finding, Page, Project } from "@/lib/types";
import { formatBytes, formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { AssetTypeBadge, SeverityBadge, StateBadge, StatusBadge, VerificationBadge } from "@/components/badges";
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
  Progress,
  Select,
  SuccessNote,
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

const ASSET_TYPES: AssetType[] = ["website", "domain", "api", "repository", "android", "ios", "container"];
const ENVIRONMENTS = ["development", "staging", "production"];
const CRITICALITIES = ["low", "medium", "high", "critical"];

export function AssetsPage() {
  const { can } = useAuth();
  const [type, setType] = useState("");
  const [verification, setVerification] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [createOpen, setCreateOpen] = useState(false);
  const queryClient = useQueryClient();
  const [form, setForm] = useState({
    name: "",
    type: "website" as AssetType,
    identifier: "",
    project_id: "",
    environment: "production",
    criticality: "medium",
    data_classification: "internal",
    tags: "",
  });

  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects") });
  const assets = useQuery({
    queryKey: ["assets", type, verification, q, page],
    queryFn: () => api.get<Page<Asset>>(`/assets${queryString({ type, verification_status: verification, q, page, size: 25 })}`),
  });

  const create = useMutation({
    mutationFn: () =>
      api.post<Asset>("/assets", {
        ...form,
        project_id: form.project_id || null,
        tags: form.tags ? form.tags.split(",").map((tag) => tag.trim()).filter(Boolean) : [],
      }),
    onSuccess: (asset) => {
      toast.success("Asset registered", { description: "Verify ownership before any active scanning." });
      setCreateOpen(false);
      setForm({ ...form, name: "", identifier: "", tags: "" });
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      navigate(`/assets/${asset.id}`);
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not register asset"),
  });

  const navigate = useNavigate();
  const totalPages = Math.max(1, Math.ceil((assets.data?.total ?? 0) / 25));

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Attack surface"
        title="Assets"
        description="Websites, APIs, repositories, mobile packages and container images registered for authorized testing."
        actions={can("assets:write") ? <Button size="sm" onClick={() => setCreateOpen(true)}><Plus className="h-3.5 w-3.5" /> Register asset</Button> : undefined}
      />

      <Card>
        <CardContent className="flex flex-wrap gap-2">
          <Input value={q} onChange={(event) => { setQ(event.target.value); setPage(1); }} placeholder="Search name or identifier" className="max-w-xs" aria-label="Search assets" />
          <Select value={type} onChange={(event) => { setType(event.target.value); setPage(1); }} className="w-40" aria-label="Asset type">
            <option value="">All types</option>
            {ASSET_TYPES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
          </Select>
          <Select value={verification} onChange={(event) => { setVerification(event.target.value); setPage(1); }} className="w-44" aria-label="Verification status">
            <option value="">Any verification</option>
            {["verified", "pending", "unverified", "failed"].map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
          </Select>
        </CardContent>
        {assets.isLoading ? <PageLoader message="Loading assets" /> : null}
        {assets.error ? <PageError error={assets.error} /> : null}
        {assets.data?.items.length === 0 ? (
          <EmptyState icon={<Boxes className="h-5 w-5" />} title="No assets yet" description="Register a website, domain, API, repository, mobile package or container image to start." action={can("assets:write") ? <Button size="sm" variant="outline" onClick={() => setCreateOpen(true)}>Register your first asset</Button> : undefined} />
        ) : null}
        {assets.data?.items.length ? (
          <>
            <Table>
              <THead><TR><TH>Asset</TH><TH>Type</TH><TH>Project</TH><TH>Environment</TH><TH>Verification</TH><TH>Open</TH><TH>Scans</TH></TR></THead>
              <TBody>
                {assets.data.items.map((asset) => (
                  <TR key={asset.id}>
                    <TD>
                      <Link to={`/assets/${asset.id}`} className="text-[13px] font-medium no-underline hover:text-primary">{asset.name}</Link>
                      <span className="block max-w-[300px] truncate font-mono text-[10px] text-muted-foreground">{asset.identifier}</span>
                    </TD>
                    <TD><AssetTypeBadge type={asset.type} /></TD>
                    <TD><span className="text-[11px] text-muted">{asset.project_name ?? "—"}</span></TD>
                    <TD><span className="text-[11px] text-muted">{titleCase(asset.environment)}</span></TD>
                    <TD><VerificationBadge status={asset.verification_status} /></TD>
                    <TD>
                      <span className="text-xs tabular-nums">
                        {asset.critical_findings ? <span className="text-severity-critical">{asset.critical_findings} critical</span> : asset.open_findings ? `${asset.open_findings} open` : "0"}
                      </span>
                    </TD>
                    <TD><span className="text-xs tabular-nums text-muted">{asset.assessment_count}</span></TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
              <span>{assets.data.total} assets</span>
              <div className="flex gap-1">
                <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}><ChevronLeft className="h-3.5 w-3.5" /></Button>
                <Button size="sm" variant="ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)}><ChevronRight className="h-3.5 w-3.5" /></Button>
              </div>
            </div>
          </>
        ) : null}
      </Card>

      <Dialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        title="Register an asset"
        description="Only test assets you own or are explicitly authorized to assess."
        wide
        footer={<><Button variant="ghost" onClick={() => setCreateOpen(false)}>Cancel</Button><Button loading={create.isPending} disabled={form.name.length < 2 || form.identifier.length < 3} onClick={() => create.mutate()}>Register asset</Button></>}
      >
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Name" required><Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Customer portal" /></Field>
          <Field label="Type" required>
            <Select value={form.type} onChange={(event) => setForm({ ...form, type: event.target.value as AssetType })}>
              {ASSET_TYPES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
            </Select>
          </Field>
          <div className="sm:col-span-2">
            <Field label="Identifier" required hint="URL for website/API, hostname for domain, repository URL, or package/image identifier.">
              <Input value={form.identifier} onChange={(event) => setForm({ ...form, identifier: event.target.value })} placeholder="https://app.example.com" />
            </Field>
          </div>
          <Field label="Project">
            <Select value={form.project_id} onChange={(event) => setForm({ ...form, project_id: event.target.value })}>
              <option value="">No project</option>
              {projects.data?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
            </Select>
          </Field>
          <Field label="Environment">
            <Select value={form.environment} onChange={(event) => setForm({ ...form, environment: event.target.value })}>
              {ENVIRONMENTS.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
            </Select>
          </Field>
          <Field label="Criticality"><Select value={form.criticality} onChange={(event) => setForm({ ...form, criticality: event.target.value })}>{CRITICALITIES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</Select></Field>
          <Field label="Data classification">
            <Select value={form.data_classification} onChange={(event) => setForm({ ...form, data_classification: event.target.value })}>
              {["public", "internal", "confidential", "restricted"].map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
            </Select>
          </Field>
          <div className="sm:col-span-2"><Field label="Tags" hint="Comma separated, up to 20."><Input value={form.tags} onChange={(event) => setForm({ ...form, tags: event.target.value })} placeholder="customer-facing, pci" /></Field></div>
        </div>
      </Dialog>
    </div>
  );
}

export function AssetDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const [verify, setVerify] = useState<{ method: string; token: string; instructions: string } | null>(null);
  const [verificationMethod, setVerificationMethod] = useState("dns_txt");
  const [manualNote, setManualNote] = useState("");
  const [authOpen, setAuthOpen] = useState(false);
  const [authForm, setAuthForm] = useState({ profile: "passive", attestation: "", expires_in_days: 30, path_prefix: "" });
  const [editOpen, setEditOpen] = useState(false);
  const [edit, setEdit] = useState({ name: "", criticality: "medium", environment: "production", data_classification: "internal" });

  const asset = useQuery({ queryKey: ["asset", id], queryFn: () => api.get<Asset>(`/assets/${id}`) });
  const verifications = useQuery({ queryKey: ["asset", id, "verifications"], queryFn: () => api.get<{ id: string; method: string; status: string; evidence: Record<string, unknown>; created_at: string }[]>(`/assets/${id}/verifications`) });
  const components = useQuery({ queryKey: ["asset", id, "components"], queryFn: () => api.get<{ id: string; name: string; version: string | null; ecosystem: string | null; license: string | null; is_direct: boolean }[]>(`/assets/${id}/components`) });
  const authorizations = useQuery({ queryKey: ["authorizations", id], queryFn: () => api.get<Authorization[]>(`/authorizations${queryString({ asset_id: id })}`) });
  const findings = useQuery({ queryKey: ["findings", "asset", id], queryFn: () => api.get<Page<Finding>>(`/findings${queryString({ asset_id: id, size: 10, sort: "risk" })}`) });
  const assessments = useQuery({ queryKey: ["assessments", "asset", id], queryFn: () => api.get<Page<Assessment>>(`/assessments${queryString({ asset_id: id, size: 10 })}`) });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["asset", id] });
    void queryClient.invalidateQueries({ queryKey: ["assets"] });
    void queryClient.invalidateQueries({ queryKey: ["authorizations", id] });
    void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
  };

  const startVerification = useMutation({
    mutationFn: () => api.post<{ method: string; token: string; instructions: string }>(`/assets/${id}/verify/start`),
    onSuccess: (result) => {
      setVerify(result);
      setVerificationMethod(result.method);
      void queryClient.invalidateQueries({ queryKey: ["asset", id, "verifications"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not start verification"),
  });

  const confirmVerification = useMutation({
    mutationFn: () => api.post<{ status: string }>(`/assets/${id}/verify/confirm`, { method: verificationMethod }),
    onSuccess: (result) => {
      if (result.status === "verified") toast.success("Ownership verified");
      else toast.warning("Verification not confirmed yet", { description: "The challenge is still present or returned a different value." });
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Verification failed"),
  });

  const manualVerify = useMutation({
    mutationFn: () => api.post(`/assets/${id}/verify/manual`, { note: manualNote }),
    onSuccess: () => {
      setManualNote("");
      toast.success("Manual verification recorded");
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not record manual verification"),
  });

  const requestAuth = useMutation({
    mutationFn: () =>
      api.post<Authorization>("/authorizations", {
        asset_id: id,
        profile: authForm.profile,
        attestation: authForm.attestation,
        expires_in_days: Number(authForm.expires_in_days),
        scopes: authForm.path_prefix ? [{ kind: "path_prefix", value: authForm.path_prefix }] : [],
      }),
    onSuccess: () => {
      toast.success("Authorization requested", { description: "A different teammate with approval permission must approve it." });
      setAuthOpen(false);
      setAuthForm({ ...authForm, attestation: "", path_prefix: "" });
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not request authorization"),
  });

  const decideAuth = useMutation({
    mutationFn: ({ authId, approve }: { authId: string; approve: boolean }) => api.post(`/authorizations/${authId}/decision`, { approve }),
    onSuccess: () => {
      toast.success("Authorization decision recorded");
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not record decision"),
  });

  const updateAsset = useMutation({
    mutationFn: () => api.patch(`/assets/${id}`, edit),
    onSuccess: () => {
      setEditOpen(false);
      toast.success("Asset updated");
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update asset"),
  });

  const upload = useMutation({
    mutationFn: (file: File) => {
      const form = new FormData();
      form.append("file", file);
      return api.upload<{ filename: string; size_bytes: number; sha256: string; antivirus: string }>(`/assets/${id}/artifact`, form);
    },
    onSuccess: () => {
      toast.success("Artifact uploaded", { description: "Validated, hashed and stored for isolated static analysis." });
      invalidate();
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Upload rejected"),
  });

  const remove = useMutation({
    mutationFn: () => api.del(`/assets/${id}`),
    onSuccess: () => {
      toast.success("Asset archived");
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
      navigate("/assets");
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not delete asset"),
  });

  if (asset.isLoading) return <PageLoader message="Loading asset" />;
  if (asset.error || !asset.data) return <PageError error={asset.error} />;
  const data = asset.data;
  const artifact = data.metadata?.sha256 ? data.metadata : null;
  const supportsArtifact = ["android", "ios", "container", "repository"].includes(data.type);

  return (
    <div className="space-y-5">
      <button onClick={() => navigate(-1)} className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="h-3.5 w-3.5" /> Assets</button>
      <PageHeader
        eyebrow={`${titleCase(data.type)} · ${titleCase(data.environment)}`}
        title={data.name}
        description={data.identifier}
        actions={
          <>
            <VerificationBadge status={data.verification_status} />
            {can("assets:write") ? <Button size="sm" variant="outline" onClick={() => { setEdit({ name: data.name, criticality: data.criticality, environment: data.environment, data_classification: data.data_classification }); setEditOpen(true); }}>Edit</Button> : null}
            {can("assessments:create") ? <Link to={`/assessments?new=1&asset_id=${data.id}`}><Button size="sm"><Radar className="h-3.5 w-3.5" /> New assessment</Button></Link> : null}
          </>
        }
      />

      <div className="grid gap-4 xl:grid-cols-[1.7fr_1fr]">
        <div className="space-y-4">
          <Tabs defaultValue="overview">
            <TabsList>
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="findings">Findings</TabsTrigger>
              <TabsTrigger value="assessments">Assessments</TabsTrigger>
              <TabsTrigger value="authorizations">Authorizations</TabsTrigger>
            </TabsList>
            <TabsContent value="overview">
              <Card>
                <CardHeader><CardTitle>Configuration</CardTitle><CardDescription>Metadata used for risk context and scope decisions.</CardDescription></CardHeader>
                <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                  {[
                    ["Type", titleCase(data.type)],
                    ["Project", data.project_name ?? "No project"],
                    ["Environment", titleCase(data.environment)],
                    ["Criticality", titleCase(data.criticality)],
                    ["Data classification", titleCase(data.data_classification)],
                    ["Verified at", data.verified_at ? formatDate(data.verified_at) : "Not verified"],
                    ["Open findings", String(data.open_findings)],
                    ["Critical findings", String(data.critical_findings)],
                    ["Assessments", String(data.assessment_count)],
                  ].map(([label, value]) => (
                    <div key={label} className="rounded-md border border-border bg-[#060d18] p-2.5">
                      <p className="text-[9px] uppercase tracking-wider text-muted-foreground">{label}</p>
                      <p className="mt-0.5 text-xs">{value}</p>
                    </div>
                  ))}
                  <div className="col-span-2 sm:col-span-3">
                    <p className="text-[9px] uppercase tracking-wider text-muted-foreground">Tags</p>
                    <div className="mt-1 flex flex-wrap gap-1">{data.tags.length ? data.tags.map((tag) => <span key={tag} className="rounded border border-border px-1.5 py-0.5 text-[10px] text-muted">{tag}</span>) : <span className="text-xs text-muted-foreground">None</span>}</div>
                  </div>
                </CardContent>
              </Card>

              <Card className="mt-4">
                <CardHeader><CardTitle>Dependency inventory</CardTitle><CardDescription>Components extracted by SCA and container scanners.</CardDescription></CardHeader>
                {components.data?.length ? (
                  <Table>
                    <THead><TR><TH>Package</TH><TH>Version</TH><TH>Ecosystem</TH><TH>License</TH><TH>Direct</TH></TR></THead>
                    <TBody>{components.data.map((component) => (
                      <TR key={component.id}><TD className="font-mono text-[11px]">{component.name}</TD><TD className="text-[11px]">{component.version ?? "—"}</TD><TD className="text-[11px]">{component.ecosystem ?? "—"}</TD><TD className="text-[11px]">{component.license ?? "—"}</TD><TD className="text-[11px]">{component.is_direct ? "Yes" : "Transitive"}</TD></TR>
                    ))}</TBody>
                  </Table>
                ) : <EmptyState title="No component inventory" description="Run a dependency or container scan to populate this list." icon={<Boxes className="h-5 w-5" />} />}
              </Card>
            </TabsContent>

            <TabsContent value="findings">
              <Card>
                <CardHeader><CardTitle>Open findings</CardTitle><CardDescription>Top 10 by contextual risk for this asset.</CardDescription></CardHeader>
                {findings.data?.items.length ? (
                  <Table>
                    <THead><TR><TH>Finding</TH><TH>Severity</TH><TH>Status</TH><TH>Priority</TH></TR></THead>
                    <TBody>{findings.data.items.map((finding) => (
                      <TR key={finding.id}><TD><Link to={`/findings/${finding.id}`} className="text-xs no-underline hover:text-primary">{finding.title}</Link></TD><TD><SeverityBadge severity={finding.severity} /></TD><TD><StatusBadge status={finding.status} /></TD><TD><span className="text-[10px] uppercase text-muted">{finding.risk_priority}</span></TD></TR>
                    ))}</TBody>
                  </Table>
                ) : <EmptyState title="No findings for this asset" description="Run an authorized assessment to look for vulnerabilities." icon={<FileSearch className="h-5 w-5" />} />}
              </Card>
            </TabsContent>

            <TabsContent value="assessments">
              <Card>
                <CardHeader><CardTitle>Assessment history</CardTitle><CardDescription>Every run records its engines, scope and outcome.</CardDescription></CardHeader>
                {assessments.data?.items.length ? (
                  <Table>
                    <THead><TR><TH>Assessment</TH><TH>State</TH><TH>Engines</TH><TH>Finished</TH></TR></THead>
                    <TBody>{assessments.data.items.map((item) => (
                      <TR key={item.id}><TD><Link to={`/assessments/${item.id}`} className="text-xs no-underline hover:text-primary">{item.name}</Link></TD><TD><StateBadge state={item.state} /></TD><TD><span className="text-[10px] text-muted">{item.engines.join(", ")}</span></TD><TD><span className="text-[10px] text-muted-foreground">{item.finished_at ? formatDate(item.finished_at) : "—"}</span></TD></TR>
                    ))}</TBody>
                  </Table>
                ) : <EmptyState title="No assessments yet" description="Create an assessment for this asset. Active engines require an approved authorization." icon={<Radar className="h-5 w-5" />} />}
              </Card>
            </TabsContent>

            <TabsContent value="authorizations">
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <div><CardTitle>Testing authorizations</CardTitle><CardDescription>Active scans require an approved scope. The requester cannot approve their own authorization.</CardDescription></div>
                  {can("assets:verify") ? <Button size="sm" variant="outline" onClick={() => setAuthOpen(true)}><KeyRound className="h-3.5 w-3.5" /> Request scope</Button> : null}
                </CardHeader>
                {authorizations.data?.length ? (
                  <div className="divide-y divide-border/60">
                    {authorizations.data.map((authorization) => (
                      <div key={authorization.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
                        <div>
                          <p className="text-xs font-medium">{titleCase(authorization.profile)} profile <StateBadge state={authorization.status} /></p>
                          <p className="mt-1 text-[10px] text-muted-foreground">
                            Expires {authorization.expires_at ? formatDate(authorization.expires_at, false) : "—"} · Scopes: {authorization.scopes.length ? authorization.scopes.map((scope) => `${scope.kind}:${scope.value}`).join(", ") : "default profile scope"}
                          </p>
                          <p className="mt-1 line-clamp-2 text-[10px] text-muted-foreground">{authorization.attestation}</p>
                        </div>
                        {authorization.status === "pending" && can("authorizations:manage") ? (
                          <div className="flex gap-2">
                            <Button size="sm" variant="success" onClick={() => decideAuth.mutate({ authId: authorization.id, approve: true })}>Approve</Button>
                            <Button size="sm" variant="outline" onClick={() => decideAuth.mutate({ authId: authorization.id, approve: false })}>Revoke</Button>
                          </div>
                        ) : <StateBadge state={authorization.status} />}
                      </div>
                    ))}
                  </div>
                ) : <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="No authorizations" description="Passive checks may run on a verified asset; active profiles need explicit approval." />}
              </Card>
            </TabsContent>
          </Tabs>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader><CardTitle>Ownership verification</CardTitle><CardDescription>Required before active testing. Domain verification does not authorize every service behind it.</CardDescription></CardHeader>
            <CardContent className="space-y-3">
              {data.verification_status === "verified" ? <SuccessNote>Ownership verified {data.verified_at ? `on ${formatDate(data.verified_at)}` : ""}.</SuccessNote> : null}
              {can("assets:verify") && data.verification_status !== "verified" ? (
                <>
                  <Button size="sm" variant="secondary" className="w-full" loading={startVerification.isPending} onClick={() => startVerification.mutate()}>
                    <ShieldCheck className="h-3.5 w-3.5" /> Start verification
                  </Button>
                  {verify ? (
                    <div className="space-y-2 rounded-md border border-border bg-[#060d18] p-3">
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">{verify.method} challenge</p>
                      <p className="text-[11px] text-muted">{verify.instructions}</p>
                      <Code>{verify.token}</Code>
                      <Field label="Confirm using">
                        <Select value={verificationMethod} onChange={(event) => setVerificationMethod(event.target.value)}>
                          {["dns_txt", "http_file", "manual"].map((method) => <option key={method} value={method}>{titleCase(method)}</option>)}
                        </Select>
                      </Field>
                      <Button size="sm" className="w-full" loading={confirmVerification.isPending} onClick={() => confirmVerification.mutate()}><CheckCircle2 className="h-3.5 w-3.5" /> Check challenge</Button>
                    </div>
                  ) : null}
                  {can("authorizations:manage") ? (
                    <div className="space-y-2 border-t border-border pt-3">
                      <Field label="Manual verification (approver only)" hint="Use only with documented proof outside the platform.">
                        <Textarea value={manualNote} onChange={(event) => setManualNote(event.target.value)} placeholder="Ticket reference and proof of ownership…" className="min-h-[60px]" />
                      </Field>
                      <Button size="sm" variant="outline" className="w-full" disabled={manualNote.trim().length < 10} loading={manualVerify.isPending} onClick={() => manualVerify.mutate()}>Record manual approval</Button>
                    </div>
                  ) : null}
                </>
              ) : null}
              <div>
                <p className="mb-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">Verification history</p>
                <div className="space-y-1">
                  {verifications.data?.length ? verifications.data.slice(0, 5).map((item) => (
                    <div key={item.id} className="flex items-center justify-between rounded border border-border bg-[#060d18] px-2 py-1.5 text-[10px]">
                      <span className="text-muted">{titleCase(item.method)}</span>
                      <span className={item.status === "verified" ? "text-emerald-300" : item.status === "failed" ? "text-red-300" : "text-amber-300"}>{titleCase(item.status)}</span>
                    </div>
                  )) : <p className="text-[10px] text-muted-foreground">No attempts recorded.</p>}
                </div>
              </div>
            </CardContent>
          </Card>

          {supportsArtifact ? (
            <Card>
              <CardHeader><CardTitle>Analysis artifact</CardTitle><CardDescription>Packages are validated, hashed and only statically analysed. They are never executed.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                {artifact ? (
                  <div className="space-y-1 rounded border border-border bg-[#060d18] p-2.5 text-[10px]">
                    <p className="truncate text-muted">{String(data.metadata.filename ?? "artifact")}</p>
                    <p className="text-muted-foreground">{formatBytes(Number(data.metadata.size_bytes ?? 0))}</p>
                    <p className="break-all font-mono text-[9px] text-muted-foreground">{String(data.metadata.sha256)}</p>
                    <p className="text-muted-foreground">AV: {String(data.metadata.antivirus ?? "unknown")}</p>
                  </div>
                ) : null}
                {can("assets:write") ? (
                  <label className="flex cursor-pointer items-center justify-center gap-2 rounded-md border border-dashed border-border px-3 py-3 text-xs text-muted hover:border-primary/40">
                    <Upload className="h-3.5 w-3.5" /> {upload.isPending ? "Uploading…" : "Upload APK / IPA / image / archive"}
                    <input type="file" className="sr-only" onChange={(event) => { const file = event.target.files?.[0]; if (file) upload.mutate(file); event.target.value = ""; }} />
                  </label>
                ) : null}
              </CardContent>
            </Card>
          ) : null}

          {can("assets:delete") ? (
            <Card className="border-red-500/20">
              <CardHeader><CardTitle className="text-red-300">Danger zone</CardTitle><CardDescription>Soft delete removes the asset from active views. Running assessments must be cancelled first.</CardDescription></CardHeader>
              <CardContent>
                <Button size="sm" variant="danger" loading={remove.isPending} onClick={() => { if (window.confirm(`Delete ${data.name}? This is recorded in the audit log.`)) remove.mutate(); }}>
                  <Trash2 className="h-3.5 w-3.5" /> Delete asset
                </Button>
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>

      <Dialog
        open={authOpen}
        onOpenChange={setAuthOpen}
        title="Request testing authorization"
        description="Attest that you own or are authorized to test this asset. Approval must come from a different teammate."
        footer={<><Button variant="ghost" onClick={() => setAuthOpen(false)}>Cancel</Button><Button loading={requestAuth.isPending} disabled={authForm.attestation.trim().length < 20} onClick={() => requestAuth.mutate()}>Submit request</Button></>}
      >
        <div className="space-y-3">
          <Field label="Profile" required>
            <Select value={authForm.profile} onChange={(event) => setAuthForm({ ...authForm, profile: event.target.value })}>
              {["passive", "baseline", "api_security", "sast", "sca", "mobile_static", "container"].map((profile) => <option key={profile} value={profile}>{titleCase(profile)}</option>)}
            </Select>
          </Field>
          <Field label="Scope path prefix" hint="Optional. Limits active requests to a path, e.g. /api/v1.">
            <Input value={authForm.path_prefix} onChange={(event) => setAuthForm({ ...authForm, path_prefix: event.target.value })} placeholder="/" />
          </Field>
          <Field label="Expires in days"><Input type="number" min={1} max={365} value={authForm.expires_in_days} onChange={(event) => setAuthForm({ ...authForm, expires_in_days: Number(event.target.value) })} /></Field>
          <Field label="Attestation" required hint="At least 20 characters. This is retained in the audit trail.">
            <Textarea value={authForm.attestation} onChange={(event) => setAuthForm({ ...authForm, attestation: event.target.value })} placeholder="I confirm this organization owns this asset and authorizes the selected non-destructive tests." />
          </Field>
        </div>
      </Dialog>

      <Dialog open={editOpen} onOpenChange={setEditOpen} title="Edit asset" footer={<><Button variant="ghost" onClick={() => setEditOpen(false)}>Cancel</Button><Button loading={updateAsset.isPending} onClick={() => updateAsset.mutate()}>Save</Button></>}>
        <div className="space-y-3">
          <Field label="Name"><Input value={edit.name} onChange={(event) => setEdit({ ...edit, name: event.target.value })} /></Field>
          <Field label="Criticality"><Select value={edit.criticality} onChange={(event) => setEdit({ ...edit, criticality: event.target.value })}>{CRITICALITIES.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</Select></Field>
          <Field label="Environment"><Select value={edit.environment} onChange={(event) => setEdit({ ...edit, environment: event.target.value })}>{ENVIRONMENTS.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</Select></Field>
          <Field label="Data classification"><Select value={edit.data_classification} onChange={(event) => setEdit({ ...edit, data_classification: event.target.value })}>{["public", "internal", "confidential", "restricted"].map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}</Select></Field>
        </div>
      </Dialog>
    </div>
  );
}
