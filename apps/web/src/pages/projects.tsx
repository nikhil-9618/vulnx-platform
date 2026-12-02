import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Archive, FolderKanban, Plus, Radar, Trash2, UserPlus } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Assessment, Finding, Page, Project } from "@/lib/types";
import { formatDate, relativeTime, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { SeverityBadge, StateBadge } from "@/components/badges";
import {
  Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, EmptyState, Field, Input,
  PageHeader, Select, Table, Tabs, TabsContent, TabsList, TabsTrigger, TBody, TD, TH, THead, TR, Textarea,
} from "@/components/ui";

export function ProjectsPage() {
  const { can } = useAuth();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", key: "", description: "" });
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api.get<Project[]>("/projects") });

  const create = useMutation({
    mutationFn: () => api.post<Project>("/projects", { ...form, description: form.description || null }),
    onSuccess: (project) => {
      toast.success("Project created");
      setOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      navigate(`/projects/${project.id}`);
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not create project"),
  });

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Organize work"
        title="Projects"
        description="Group assets, assessments and findings by product or team. Project membership narrows what developers can see."
        actions={can("projects:write") ? <Button size="sm" onClick={() => setOpen(true)}><Plus className="h-3.5 w-3.5" /> New project</Button> : undefined}
      />
      {projects.isLoading ? <PageLoader message="Loading projects" /> : null}
      {projects.error ? <PageError error={projects.error} /> : null}
      {projects.data?.length === 0 ? (
        <Card>
          <EmptyState icon={<FolderKanban className="h-5 w-5" />} title="No projects" description="Projects keep assets and findings organized, and let you grant developers scoped access." action={can("projects:write") ? <Button size="sm" variant="outline" onClick={() => setOpen(true)}>Create a project</Button> : undefined} />
        </Card>
      ) : null}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {projects.data?.map((project) => (
          <Link key={project.id} to={`/projects/${project.id}`} className="no-underline">
            <Card className="h-full p-4 transition-colors hover:border-primary/40">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium text-foreground">{project.name}</p>
                  <p className="mt-0.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{project.key}</p>
                </div>
                {project.archived_at ? <span className="rounded border border-border px-1.5 py-0.5 text-[9px] uppercase text-muted">Archived</span> : null}
              </div>
              <p className="mt-2 line-clamp-2 min-h-[32px] text-xs text-muted">{project.description ?? "No description."}</p>
              <div className="mt-3 grid grid-cols-3 gap-2 border-t border-border pt-2.5 text-center">
                <div><p className="text-base font-semibold tabular-nums">{project.asset_count}</p><p className="text-[9px] uppercase tracking-wider text-muted-foreground">Assets</p></div>
                <div><p className="text-base font-semibold tabular-nums">{project.assessment_count}</p><p className="text-[9px] uppercase tracking-wider text-muted-foreground">Scans</p></div>
                <div><p className={project.critical_findings ? "text-base font-semibold tabular-nums text-severity-critical" : "text-base font-semibold tabular-nums"}>{project.open_findings}</p><p className="text-[9px] uppercase tracking-wider text-muted-foreground">Open</p></div>
              </div>
            </Card>
          </Link>
        ))}
      </div>

      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Create project"
        description="Use a stable uppercase key (for example PORTAL or API-V2)."
        footer={<><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button loading={create.isPending} disabled={form.name.length < 2 || !/^[A-Z][A-Z0-9_-]*$/.test(form.key)} onClick={() => create.mutate()}>Create</Button></>}
      >
        <div className="space-y-3">
          <Field label="Name" required><Input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Customer portal" /></Field>
          <Field label="Key" required hint="Uppercase letters, digits, dash or underscore. 2–16 characters."><Input value={form.key} onChange={(event) => setForm({ ...form, key: event.target.value.toUpperCase() })} placeholder="PORTAL" /></Field>
          <Field label="Description"><Textarea value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} placeholder="What this project covers…" /></Field>
        </div>
      </Dialog>
    </div>
  );
}

export function ProjectDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const [memberOpen, setMemberOpen] = useState(false);
  const [member, setMember] = useState({ user_id: "", role: "developer" });

  const project = useQuery({ queryKey: ["project", id], queryFn: () => api.get<Project>(`/projects/${id}`) });
  const members = useQuery({ queryKey: ["project", id, "members"], queryFn: () => api.get<{ id: string; user_id: string; email: string; full_name: string; role: string }[]>(`/projects/${id}/members`) });
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<{ id: string; full_name: string; email: string }[]>("/users"), enabled: can("members:read") });
  const assets = useQuery({ queryKey: ["assets", "project", id], queryFn: () => api.get<Page<{ id: string; name: string; type: string; verification_status: string }>>(`/assets${queryString({ project_id: id, size: 100 })}`) });
  const assessments = useQuery({ queryKey: ["assessments", "project", id], queryFn: () => api.get<Page<Assessment>>(`/assessments${queryString({ project_id: id, size: 20 })}`) });
  const findings = useQuery({ queryKey: ["findings", "project", id], queryFn: () => api.get<Page<Finding>>(`/findings${queryString({ project_id: id, size: 20 })}`) });

  const addMember = useMutation({
    mutationFn: () => api.post(`/projects/${id}/members`, member),
    onSuccess: () => {
      setMemberOpen(false);
      toast.success("Project member added");
      void queryClient.invalidateQueries({ queryKey: ["project", id, "members"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not add member"),
  });
  const removeMember = useMutation({
    mutationFn: (memberId: string) => api.del(`/projects/${id}/members/${memberId}`),
    onSuccess: () => {
      toast.success("Project member removed");
      void queryClient.invalidateQueries({ queryKey: ["project", id, "members"] });
    },
  });
  const archive = useMutation({
    mutationFn: (archived: boolean) => api.patch(`/projects/${id}`, { archived }),
    onSuccess: () => {
      toast.success("Project updated");
      void queryClient.invalidateQueries({ queryKey: ["project", id] });
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
    },
  });
  const remove = useMutation({
    mutationFn: () => api.del(`/projects/${id}`),
    onSuccess: () => {
      toast.success("Project archived for deletion");
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      navigate("/projects");
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not delete project"),
  });

  if (project.isLoading) return <PageLoader message="Loading project" />;
  if (project.error || !project.data) return <PageError error={project.error} />;
  const data = project.data;

  return (
    <div className="space-y-5">
      <button onClick={() => navigate(-1)} className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground"><ArrowLeft className="h-3.5 w-3.5" /> Projects</button>
      <PageHeader
        eyebrow={`Project ${data.key}`}
        title={data.name}
        description={data.description ?? undefined}
        actions={can("projects:write") ? (
          <>
            <Button size="sm" variant="outline" onClick={() => archive.mutate(!data.archived_at)} loading={archive.isPending}><Archive className="h-3.5 w-3.5" /> {data.archived_at ? "Restore" : "Archive"}</Button>
            {can("projects:delete") ? <Button size="sm" variant="danger" onClick={() => { if (window.confirm("Delete this project? Assets remain but are unassigned.")) remove.mutate(); }}><Trash2 className="h-3.5 w-3.5" /> Delete</Button> : null}
          </>
        ) : undefined}
      />

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[["Assets", data.asset_count], ["Assessments", data.assessment_count], ["Open findings", data.open_findings], ["Critical", data.critical_findings]].map(([label, value]) => (
          <Card key={String(label)} className="p-3"><p className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</p><p className="mt-1 text-xl font-semibold tabular-nums">{value}</p></Card>
        ))}
      </div>

      <Tabs defaultValue="assets">
        <TabsList><TabsTrigger value="assets">Assets</TabsTrigger><TabsTrigger value="assessments">Assessments</TabsTrigger><TabsTrigger value="findings">Findings</TabsTrigger><TabsTrigger value="members">Members</TabsTrigger></TabsList>
        <TabsContent value="assets">
          <Card>
            {assets.data?.items.length ? <Table><THead><TR><TH>Asset</TH><TH>Type</TH><TH>Verified</TH></TR></THead><TBody>{assets.data.items.map((asset) => <TR key={asset.id}><TD><Link to={`/assets/${asset.id}`} className="text-xs no-underline hover:text-primary">{asset.name}</Link></TD><TD className="text-[11px] text-muted">{asset.type}</TD><TD className="text-[11px]">{titleCase(asset.verification_status)}</TD></TR>)}</TBody></Table> : <EmptyState icon={<FolderKanban className="h-5 w-5" />} title="No assets in this project" description="Assign assets to this project from their detail page." />}
          </Card>
        </TabsContent>
        <TabsContent value="assessments">
          <Card>
            {assessments.data?.items.length ? <Table><THead><TR><TH>Assessment</TH><TH>State</TH><TH>Engines</TH><TH>Finished</TH></TR></THead><TBody>{assessments.data.items.map((assessment) => <TR key={assessment.id}><TD><Link to={`/assessments/${assessment.id}`} className="text-xs no-underline hover:text-primary">{assessment.name}</Link></TD><TD><StateBadge state={assessment.state} /></TD><TD className="text-[10px] text-muted">{assessment.engines.join(", ")}</TD><TD className="text-[10px] text-muted-foreground">{assessment.finished_at ? formatDate(assessment.finished_at) : "—"}</TD></TR>)}</TBody></Table> : <EmptyState icon={<Radar className="h-5 w-5" />} title="No assessments" description="Create an assessment for an asset in this project." />}
          </Card>
        </TabsContent>
        <TabsContent value="findings">
          <Card>
            {findings.data?.items.length ? <Table><THead><TR><TH>Finding</TH><TH>Severity</TH><TH>Seen</TH></TR></THead><TBody>{findings.data.items.map((finding) => <TR key={finding.id}><TD><Link to={`/findings/${finding.id}`} className="text-xs no-underline hover:text-primary">{finding.title}</Link></TD><TD><SeverityBadge severity={finding.severity} /></TD><TD className="text-[10px] text-muted-foreground">{relativeTime(finding.created_at)}</TD></TR>)}</TBody></Table> : <EmptyState title="No findings" description="Nothing has been reported for assets in this project yet." />}
          </Card>
        </TabsContent>
        <TabsContent value="members">
          <Card>
            <CardHeader className="flex-row items-center justify-between">
              <div><CardTitle>Project members</CardTitle><CardDescription>Only listed members (plus organization owners) can see this project's findings.</CardDescription></div>
              {can("projects:write") ? <Button size="sm" variant="outline" onClick={() => setMemberOpen(true)}><UserPlus className="h-3.5 w-3.5" /> Add member</Button> : null}
            </CardHeader>
            {members.data?.length ? (
              <div className="divide-y divide-border/60">
                {members.data.map((item) => (
                  <div key={item.id} className="flex items-center justify-between gap-2 px-5 py-2.5 text-xs">
                    <div><p className="font-medium">{item.full_name}</p><p className="text-[10px] text-muted-foreground">{item.email} · {titleCase(item.role)}</p></div>
                    {can("projects:write") ? <Button size="sm" variant="ghost" onClick={() => removeMember.mutate(item.id)}>Remove</Button> : null}
                  </div>
                ))}
              </div>
            ) : <EmptyState title="No project-specific members" description="Organization-wide access still applies according to role." />}
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog open={memberOpen} onOpenChange={setMemberOpen} title="Add project member" description="Project members get scoped visibility; organization role still controls actions." footer={<><Button variant="ghost" onClick={() => setMemberOpen(false)}>Cancel</Button><Button disabled={!member.user_id} loading={addMember.isPending} onClick={() => addMember.mutate()}>Add member</Button></>}>
        <div className="space-y-3">
          <Field label="Member"><Select value={member.user_id} onChange={(event) => setMember({ ...member, user_id: event.target.value })}><option value="">Select a member</option>{users.data?.map((user) => <option key={user.id} value={user.id}>{user.full_name} ({user.email})</option>)}</Select></Field>
          <Field label="Project role"><Select value={member.role} onChange={(event) => setMember({ ...member, role: event.target.value })}>{["developer", "analyst", "auditor"].map((role) => <option key={role} value={role}>{titleCase(role)}</option>)}</Select></Field>
        </div>
      </Dialog>
    </div>
  );
}
