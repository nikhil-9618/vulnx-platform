import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Bot, Database, Flag, ShieldAlert, ServerCog, Users } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import { formatBytes, formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, Field, Input, MetricCard, PageHeader, Select, Switch, Table, TBody, TD, TH, THead, TR, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";

interface AdminOverview {
  users: number;
  organizations: number;
  assessments_by_state: Record<string, number>;
  queue_depth: number;
  workers_active: number;
  scanner_health: Record<string, unknown>[];
  storage_bytes: number;
}

interface AdminUser {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_platform_admin: boolean;
  email_verified: boolean;
  mfa_enabled: boolean;
  created_at: string;
}

interface FlagRow {
  key: string;
  description: string;
  enabled: boolean;
  updated_at: string;
}

interface AiConfig {
  provider: string;
  base_url: string | null;
  model: string | null;
  api_key_set: boolean;
  source: string;
}

export function AdminPage() {
  const queryClient = useQueryClient();
  const [userQuery, setUserQuery] = useState("");
  const [ai, setAi] = useState({ provider: "disabled", base_url: "", model: "", api_key: "" });

  const overview = useQuery({ queryKey: ["admin", "overview"], queryFn: () => api.get<AdminOverview>("/admin/overview") });
  const users = useQuery({ queryKey: ["admin", "users", userQuery], queryFn: () => api.get<{ items: AdminUser[]; total: number }>(`/admin/users?size=50&q=${encodeURIComponent(userQuery)}`) });
  const failed = useQuery({ queryKey: ["admin", "failed"], queryFn: () => api.get<{ id: string; name: string; organization_id: string; error_code: string | null; error_message: string | null; finished_at: string | null }[]>("/admin/assessments/failed") });
  const queues = useQuery({ queryKey: ["admin", "queues"], queryFn: () => api.get<{ by_engine_state: { engine: string; state: string; count: number }[]; recent_failures: { id: string; assessment_id: string; engine: string; error_code: string | null; error_message: string | null; finished_at: string | null }[]; queue_mode: string }>("/admin/queues") });
  const flags = useQuery({ queryKey: ["admin", "flags"], queryFn: () => api.get<FlagRow[]>("/admin/feature-flags") });
  const aiConfig = useQuery({ queryKey: ["admin", "ai"], queryFn: () => api.get<AiConfig>("/admin/ai-config") });

  const toggleUser = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) => api.patch(`/admin/users/${id}`, { is_active: active }),
    onSuccess: () => { toast.success("User updated"); void queryClient.invalidateQueries({ queryKey: ["admin", "users"] }); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update user"),
  });
  const setFlag = useMutation({
    mutationFn: (flag: FlagRow) => api.put("/admin/feature-flags", { key: flag.key, description: flag.description, enabled: !flag.enabled }),
    onSuccess: () => { toast.success("Feature flag updated"); void queryClient.invalidateQueries({ queryKey: ["admin", "flags"] }); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update flag"),
  });
  const saveAi = useMutation({
    mutationFn: () => api.put<AiConfig>("/admin/ai-config", { provider: ai.provider, base_url: ai.base_url || null, model: ai.model || null, api_key: ai.api_key || null }),
    onSuccess: () => { toast.success("AI configuration saved"); setAi({ ...ai, api_key: "" }); void queryClient.invalidateQueries({ queryKey: ["admin", "ai"] }); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not save configuration"),
  });
  const testAi = useMutation({
    mutationFn: () => api.post<{ ok: boolean; message: string }>("/admin/ai-config/test"),
    onSuccess: (result) => toast[result.ok ? "success" : "error"](result.message),
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Test failed"),
  });

  if (overview.isLoading) return <PageLoader message="Loading platform overview" />;
  if (overview.error || !overview.data) return <PageError error={overview.error} />;
  const data = overview.data;

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Elevated access · audited"
        title="Platform administration"
        description="User and organization operations, scanner and worker health, queues, feature flags and AI provider configuration. Every change is audited."
      />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <MetricCard label="Users" value={data.users} icon={<Users className="h-4 w-4" />} />
        <MetricCard label="Organizations" value={data.organizations} icon={<Database className="h-4 w-4" />} />
        <MetricCard label="Queue depth" value={data.queue_depth} tone={data.queue_depth > 0 ? "medium" : "default"} icon={<Activity className="h-4 w-4" />} hint={queues.data?.queue_mode} />
        <MetricCard label="Running" value={data.workers_active} icon={<ServerCog className="h-4 w-4" />} hint="Assessments in progress" />
        <MetricCard label="Storage" value={formatBytes(data.storage_bytes)} icon={<Database className="h-4 w-4" />} />
      </div>

      <Tabs defaultValue="health">
        <TabsList><TabsTrigger value="health">Scanner health</TabsTrigger><TabsTrigger value="failed">Failures &amp; queues</TabsTrigger><TabsTrigger value="users">Users</TabsTrigger><TabsTrigger value="flags">Flags &amp; AI</TabsTrigger></TabsList>

        <TabsContent value="health">
          <Card>
            <CardHeader><CardTitle>Scanner integrations</CardTitle><CardDescription>Detected binaries and API configuration. Unavailable engines fail scans with an actionable message; they never fabricate findings.</CardDescription></CardHeader>
            {data.scanner_health.length ? (
              <Table>
                <THead><TR><TH>Engine</TH><TH>Status</TH><TH>Detail</TH></TR></THead>
                <TBody>{data.scanner_health.map((scanner, index) => {
                  const entries = Object.entries(scanner);
                  const engine = String(scanner.engine ?? scanner.name ?? `scanner-${index}`);
                  const available = Boolean(scanner.available ?? scanner.installed ?? scanner.ok);
                  return (
                    <TR key={engine}>
                      <TD className="text-xs font-medium">{engine}</TD>
                      <TD><Badge className={available ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-amber-500/40 bg-amber-500/10 text-amber-300"}>{available ? "Available" : "Unavailable"}</Badge></TD>
                      <TD><span className="block max-w-xl truncate text-[10px] text-muted-foreground" title={entries.map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`).join(" · ")}>{entries.filter(([key]) => !["engine", "name", "available", "installed", "ok"].includes(key)).map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`).join(" · ") || "—"}</span></TD>
                    </TR>
                  );
                })}</TBody>
              </Table>
            ) : <EmptyState icon={<ServerCog className="h-5 w-5" />} title="No scanner health data" />}
          </Card>
        </TabsContent>

        <TabsContent value="failed">
          <div className="grid gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Failed assessments</CardTitle><CardDescription>Most recent failures across all tenants.</CardDescription></CardHeader>
              {failed.data?.length ? (
                <div className="divide-y divide-border/60">{failed.data.map((item) => (
                  <div key={item.id} className="px-5 py-3 text-xs">
                    <p className="font-medium">{item.name}</p>
                    <p className="mt-0.5 text-[10px] text-red-300">{item.error_code}: {item.error_message}</p>
                    <p className="text-[9px] text-muted-foreground">{formatDate(item.finished_at)} · org {item.organization_id}</p>
                  </div>
                ))}</div>
              ) : <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title="No failed assessments" description="Failures appear here with sanitized error codes." />}
            </Card>
            <Card>
              <CardHeader><CardTitle>Queues</CardTitle><CardDescription>Job state by engine. Queue mode indicates the local or Celery executor.</CardDescription></CardHeader>
              <CardContent className="space-y-2">
                {queues.data?.by_engine_state.map((row) => (
                  <div key={`${row.engine}-${row.state}`} className="flex items-center justify-between rounded border border-border bg-[#060d18] px-2.5 py-1.5 text-[11px]">
                    <span>{row.engine}</span><span className="text-muted-foreground">{titleCase(row.state)}</span><span className="font-mono tabular-nums">{row.count}</span>
                  </div>
                ))}
                {queues.data?.recent_failures.length ? <p className="pt-2 text-[10px] text-muted-foreground">{queues.data.recent_failures.length} recent failed jobs. Investigate engine availability and target reachability.</p> : null}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="users">
          <Card>
            <CardHeader><CardTitle>Users</CardTitle><CardDescription>Deactivation blocks sign-in. Platform administrator access is separate from organization roles.</CardDescription></CardHeader>
            <CardContent><Input value={userQuery} onChange={(event) => setUserQuery(event.target.value)} placeholder="Search name or email" className="max-w-sm" aria-label="Search users" /></CardContent>
            {users.data?.items.length ? (
              <Table>
                <THead><TR><TH>User</TH><TH>Verified</TH><TH>MFA</TH><TH>Admin</TH><TH>Status</TH><TH /></TR></THead>
                <TBody>{users.data.items.map((user) => (
                  <TR key={user.id}>
                    <TD><p className="text-xs font-medium">{user.full_name}</p><p className="text-[10px] text-muted-foreground">{user.email}</p></TD>
                    <TD className="text-[10px]">{user.email_verified ? "Yes" : "No"}</TD>
                    <TD className="text-[10px]">{user.mfa_enabled ? "Enabled" : "Off"}</TD>
                    <TD className="text-[10px]">{user.is_platform_admin ? "Platform admin" : "—"}</TD>
                    <TD><Badge className={user.is_active ? "border-emerald-500/40 text-emerald-300" : "border-red-500/40 text-red-300"}>{user.is_active ? "Active" : "Disabled"}</Badge></TD>
                    <TD><Button size="sm" variant="ghost" onClick={() => toggleUser.mutate({ id: user.id, active: !user.is_active })}>{user.is_active ? "Deactivate" : "Activate"}</Button></TD>
                  </TR>
                ))}</TBody>
              </Table>
            ) : <EmptyState icon={<Users className="h-5 w-5" />} title="No users match" />}
          </Card>
        </TabsContent>

        <TabsContent value="flags">
          <div className="grid gap-4 xl:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Feature flags</CardTitle><CardDescription>Runtime toggles. Changes are audited with the administrator identity.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                {flags.data?.map((flag) => (
                  <div key={flag.key} className="space-y-1 border-b border-border/60 pb-2.5">
                    <Switch checked={flag.enabled} onCheckedChange={() => setFlag.mutate(flag)} label={flag.key} />
                    <p className="text-[10px] text-muted-foreground">{flag.description || "No description"} · updated {formatDate(flag.updated_at)}</p>
                  </div>
                ))}
                {flags.data?.length === 0 ? <p className="text-xs text-muted-foreground">No feature flags defined yet.</p> : null}
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>AI provider</CardTitle><CardDescription>Stored encrypted server-side. The platform keeps working with the deterministic fallback when disabled.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                {aiConfig.data ? <p className="text-[11px] text-muted">Current: <strong>{aiConfig.data.provider}</strong>{aiConfig.data.model ? ` · ${aiConfig.data.model}` : ""} · key {aiConfig.data.api_key_set ? "set" : "not set"} · source {aiConfig.data.source}</p> : null}
                <Field label="Provider">
                  <Select value={ai.provider || (aiConfig.data?.provider ?? "disabled")} onChange={(event) => setAi({ ...ai, provider: event.target.value })}>
                    <option value="disabled">Disabled (deterministic fallback)</option>
                    <option value="openai_compatible">OpenAI-compatible endpoint</option>
                  </Select>
                </Field>
                <Field label="Base URL"><Input value={ai.base_url} onChange={(event) => setAi({ ...ai, base_url: event.target.value })} placeholder={aiConfig.data?.base_url ?? "https://api.example.com/v1"} /></Field>
                <Field label="Model"><Input value={ai.model} onChange={(event) => setAi({ ...ai, model: event.target.value })} placeholder={aiConfig.data?.model ?? "model-name"} /></Field>
                <Field label="API key" hint="Leave blank to keep the existing key. Never stored in browser storage."><Input type="password" value={ai.api_key} onChange={(event) => setAi({ ...ai, api_key: event.target.value })} autoComplete="off" /></Field>
                <div className="flex gap-2">
                  <Button size="sm" loading={saveAi.isPending} onClick={() => saveAi.mutate()}><Bot className="h-3.5 w-3.5" /> Save</Button>
                  <Button size="sm" variant="outline" loading={testAi.isPending} onClick={() => testAi.mutate()}>Test connection</Button>
                </div>
              </CardContent>
            </Card>
          </div>
          <Card className="mt-4">
            <CardHeader><CardTitle>Operational notes</CardTitle><CardDescription>Platform administrators do not receive customer source code or secret values.</CardDescription></CardHeader>
            <CardContent className="grid gap-2 text-[11px] text-muted sm:grid-cols-2">
              <p className="flex items-start gap-1.5"><Flag className="mt-0.5 h-3 w-3 text-primary" /> Changes are written to the platform audit log with actor and request ID.</p>
              <p className="flex items-start gap-1.5"><Database className="mt-0.5 h-3 w-3 text-primary" /> Storage usage counts tenant artifacts and reports in the configured object storage.</p>
              <p className="flex items-start gap-1.5"><Link to="/audit" className="text-primary">Organization audit →</Link> remains tenant-scoped.</p>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
