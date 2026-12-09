import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  KeyRound,
  Link2,
  Loader2,
  Plug,
  Power,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  Field,
  Input,
  Select,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui";

type ProviderField = {
  name: string;
  label: string;
  required: boolean;
  secret: boolean;
  placeholder: string;
  help: string;
};

type ProviderStatus = {
  id: string;
  name: string;
  category: string;
  category_label: string;
  description: string;
  docs_url: string;
  status: "connected" | "error" | "unconfigured" | "unverified" | "disabled";
  configured: boolean;
  enabled: boolean;
  configurable: boolean;
  toggleable: boolean;
  credential_source: "org" | "environment" | "none";
  missing_fields: string[];
  note: string;
  tags: string[];
  fields: ProviderField[];
  values: Record<string, string>;
  last_checked_at: string | null;
  last_ok_at: string | null;
  last_error: string | null;
  last_detail: string | null;
  latency_ms: number | null;
};

type ProviderList = { providers: ProviderStatus[] };

type RepositoryRow = {
  id: string;
  full_name: string;
  private: boolean;
  default_branch: string;
  html_url: string | null;
  language: string | null;
  last_scanned_at: string | null;
};

const STATUS_STYLE: Record<ProviderStatus["status"], { label: string; className: string }> = {
  connected: { label: "Connected", className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" },
  error: { label: "Error", className: "border-destructive/40 bg-destructive/10 text-destructive" },
  unconfigured: { label: "Not configured", className: "border-border bg-raised text-muted" },
  unverified: { label: "Not verified", className: "border-amber-500/40 bg-amber-500/10 text-amber-300" },
  disabled: { label: "Disabled", className: "border-border bg-raised text-muted" },
};

function timeAgo(value: string | null) {
  if (!value) return "never";
  const date = new Date(value);
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return date.toLocaleString();
}

export function IntegrationsPage() {
  const { can } = useAuth();
  const manage = can("integrations:manage");
  const queryClient = useQueryClient();
  const [refresh, setRefresh] = useState(false);
  const [active, setActive] = useState<ProviderStatus | null>(null);
  const [form, setForm] = useState<Record<string, string>>({});
  const [repoDialog, setRepoDialog] = useState<RepositoryRow | null>(null);
  const [attestation, setAttestation] = useState("I confirm this repository belongs to my organization and may be scanned.");

  const providers = useQuery({
    queryKey: ["integrations", "providers", refresh],
    queryFn: () => api.get<ProviderList>(`/integrations/providers${refresh ? "?refresh=true" : ""}`),
    refetchInterval: refresh ? false : 60_000,
  });

  const scanners = useQuery({
    queryKey: ["scanners", "health"],
    queryFn: () => api.get<{ scanners: { engine: string; available: boolean; detail: string }[]; available: number; total: number }>("/scanners/health"),
  });

  const github = useQuery({
    queryKey: ["github", "repositories"],
    queryFn: () => api.get<{ connected: boolean; login: string | null; repositories: RepositoryRow[] }>("/github/repositories"),
    enabled: can("integrations:read"),
  });

  const grouped = useMemo(() => {
    const map = new Map<string, { label: string; items: ProviderStatus[] }>();
    (providers.data?.providers ?? []).forEach((item) => {
      if (!map.has(item.category)) map.set(item.category, { label: item.category_label, items: [] });
      map.get(item.category)!.items.push(item);
    });
    return Array.from(map.entries());
  }, [providers.data]);

  const test = useMutation({
    mutationFn: (provider: string) => api.post<{ ok: boolean; detail: string; latency_ms: number }>(`/integrations/providers/${provider}/test`),
    onSuccess: (result) => {
      if (result.ok) toast.success(`Connection verified in ${result.latency_ms} ms`, { description: result.detail });
      else toast.error("Connection failed", { description: result.detail });
      void queryClient.invalidateQueries({ queryKey: ["integrations"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not test the connection"),
  });

  const configure = useMutation({
    mutationFn: (payload: { provider: string; values: Record<string, string> }) =>
      api.post<ProviderStatus>(`/integrations/providers/${payload.provider}/configure`, { values: payload.values, enabled: true }),
    onSuccess: (status) => {
      setActive(null);
      setForm({});
      toast.success(`${status.name} saved`, { description: status.status === "connected" ? "Live check passed." : status.last_error ?? "Run a connection test to verify." });
      void queryClient.invalidateQueries({ queryKey: ["integrations"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not save credentials"),
  });

  const toggle = useMutation({
    mutationFn: (payload: { provider: string; enabled: boolean }) =>
      api.patch(`/integrations/providers/${payload.provider}/toggle`, { enabled: payload.enabled }),
    onSuccess: () => {
      toast.success("Integration updated");
      void queryClient.invalidateQueries({ queryKey: ["integrations"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update the integration"),
  });

  const remove = useMutation({
    mutationFn: (provider: string) => api.del(`/integrations/providers/${provider}`),
    onSuccess: () => {
      toast.success("Credentials removed");
      void queryClient.invalidateQueries({ queryKey: ["integrations"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not remove the credentials"),
  });

  const connectGithub = useMutation({
    mutationFn: () => api.get<{ authorize_url: string }>("/github/connect"),
    onSuccess: (data) => {
      window.location.href = data.authorize_url;
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "GitHub OAuth is not configured"),
  });

  const scanRepository = useMutation({
    mutationFn: (payload: { id: string; attestation: string }) =>
      api.post<{ assessment_id: string; state: string; engines: string[] }>(`/github/repositories/${payload.id}/scan`, {
        confirm: true,
        attestation: payload.attestation,
      }),
    onSuccess: (result) => {
      setRepoDialog(null);
      toast.success("Repository scan queued", { description: `${result.engines.join(", ")} · assessment ${result.assessment_id.slice(0, 8)}` });
      void queryClient.invalidateQueries({ queryKey: ["github"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not start the scan"),
  });

  const openConfigure = (provider: ProviderStatus) => {
    setActive(provider);
    setForm({});
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Integrations</h1>
          <p className="text-sm text-muted-foreground">
            Status comes from live checks. A saved key alone never shows a service as connected.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" onClick={() => setRefresh((value) => !value)} loading={providers.isFetching}>
            <RefreshCw className="h-4 w-4" aria-hidden /> {refresh ? "Stop live checks" : "Run live checks"}
          </Button>
          <Button variant="ghost" onClick={() => void providers.refetch()}>
            Reload list
          </Button>
        </div>
      </header>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardContent className="py-4">
            <p className="text-[11px] uppercase tracking-wide text-muted-foreground">Connected</p>
            <p className="mt-1 text-2xl font-semibold">
              {providers.data?.providers.filter((row) => row.status === "connected").length ?? 0}
              <span className="text-sm text-muted-foreground"> / {providers.data?.providers.length ?? 0}</span>
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-[11px] uppercase tracking-wide text-muted-foreground">Needs attention</p>
            <p className="mt-1 text-2xl font-semibold">
              {providers.data?.providers.filter((row) => row.status === "error").length ?? 0}
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="py-4">
            <p className="text-[11px] uppercase tracking-wide text-muted-foreground">Scanner engines ready</p>
            <p className="mt-1 text-2xl font-semibold">
              {scanners.data ? `${scanners.data.available} / ${scanners.data.total}` : "–"}
            </p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <div>
            <CardTitle>GitHub repositories</CardTitle>
            <CardDescription>Only repositories you select are downloaded and scanned. Tokens are encrypted at rest.</CardDescription>
          </div>
          <Button size="sm" onClick={() => connectGithub.mutate()} loading={connectGithub.isPending}>
            <Link2 className="h-4 w-4" aria-hidden /> {github.data?.connected ? "Reconnect GitHub" : "Connect GitHub"}
          </Button>
        </CardHeader>
        <CardContent className="space-y-2">
          {github.data?.connected ? (
            github.data.repositories.length === 0 ? (
              <p className="text-xs text-muted-foreground">Connected as {github.data.login}. No repositories synced yet.</p>
            ) : (
              github.data.repositories.slice(0, 12).map((repo) => (
                <div key={repo.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/60 px-3 py-2">
                  <div className="min-w-0">
                    <p className="truncate text-sm text-foreground">{repo.full_name}</p>
                    <p className="text-[11px] text-muted-foreground">
                      {repo.private ? "private" : "public"} · {repo.default_branch} · last scan {timeAgo(repo.last_scanned_at)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {repo.html_url ? (
                      <a href={repo.html_url} target="_blank" rel="noreferrer" className="text-xs text-muted hover:text-foreground">
                        Open
                      </a>
                    ) : null}
                    <Button size="sm" variant="secondary" onClick={() => setRepoDialog(repo)}>
                      Scan repository
                    </Button>
                  </div>
                </div>
              ))
            )
          ) : (
            <p className="text-xs text-muted-foreground">
              {github.isError ? "GitHub is not configured on this server." : "No GitHub account connected for this organization."}
            </p>
          )}
        </CardContent>
      </Card>

      {providers.isLoading ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading integrations
        </div>
      ) : providers.isError ? (
        <Card>
          <CardContent className="flex items-center gap-2 py-6 text-sm text-destructive">
            <AlertTriangle className="h-4 w-4" aria-hidden /> Could not load integrations.
          </CardContent>
        </Card>
      ) : (
        <Tabs defaultValue={grouped[0]?.[0] ?? "ai"}>
          <TabsList className="flex-wrap">
            {grouped.map(([key, group]) => (
              <TabsTrigger key={key} value={key}>
                {group.label} <span className="text-[10px] text-muted-foreground">{group.items.length}</span>
              </TabsTrigger>
            ))}
          </TabsList>
          {grouped.map(([key, group]) => (
            <TabsContent key={key} value={key}>
              <div className="grid gap-4 lg:grid-cols-2">
                {group.items.map((provider) => {
                  const style = STATUS_STYLE[provider.status];
                  return (
                    <Card key={provider.id} className="flex flex-col">
                      <CardHeader>
                        <div className="flex items-start justify-between gap-3">
                          <div>
                            <CardTitle className="flex items-center gap-2">
                              <Plug className="h-4 w-4 text-muted" aria-hidden /> {provider.name}
                            </CardTitle>
                            <CardDescription className="mt-1">{provider.description}</CardDescription>
                          </div>
                          <Badge className={style.className}>{style.label}</Badge>
                        </div>
                      </CardHeader>
                      <CardContent className="flex flex-1 flex-col gap-3">
                        <dl className="grid grid-cols-2 gap-2 text-[11px] text-muted-foreground">
                          <div>
                            <dt>Last check</dt>
                            <dd className="text-foreground">{timeAgo(provider.last_checked_at)}</dd>
                          </div>
                          <div>
                            <dt>Last success</dt>
                            <dd className="text-foreground">{timeAgo(provider.last_ok_at)}</dd>
                          </div>
                          <div>
                            <dt>Credentials</dt>
                            <dd className="text-foreground">{provider.credential_source}</dd>
                          </div>
                          <div>
                            <dt>Latency</dt>
                            <dd className="text-foreground">{provider.latency_ms != null ? `${provider.latency_ms} ms` : "–"}</dd>
                          </div>
                        </dl>

                        {provider.last_error ? (
                          <p className="flex items-start gap-1.5 rounded-md border border-destructive/30 bg-destructive/10 px-2 py-1.5 text-[11px] text-destructive">
                            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> {provider.last_error}
                          </p>
                        ) : provider.last_detail ? (
                          <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
                            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden /> {provider.last_detail}
                          </p>
                        ) : null}

                        {provider.missing_fields.length > 0 ? (
                          <p className="text-[11px] text-amber-300">
                            Missing: {provider.missing_fields.join(", ")}
                          </p>
                        ) : null}

                        {Object.keys(provider.values).length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {Object.entries(provider.values).map(([field, value]) => (
                              <span key={field} className="rounded border border-border bg-[#060d1a] px-1.5 py-0.5 font-mono text-[10px] text-muted">
                                {field}: {value}
                              </span>
                            ))}
                          </div>
                        ) : null}

                        {provider.note ? <p className="text-[11px] text-muted-foreground">{provider.note}</p> : null}

                        <div className="mt-auto flex flex-wrap items-center gap-2 pt-1">
                          <Button size="sm" variant="secondary" onClick={() => test.mutate(provider.id)} loading={test.isPending && test.variables === provider.id}>
                            <Power className="h-3.5 w-3.5" aria-hidden /> Test connection
                          </Button>
                          {provider.configurable ? (
                            <Button size="sm" variant="outline" disabled={!manage} onClick={() => openConfigure(provider)}>
                              <KeyRound className="h-3.5 w-3.5" aria-hidden /> Configure
                            </Button>
                          ) : null}
                          {provider.toggleable && provider.configured && manage ? (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => toggle.mutate({ provider: provider.id, enabled: !provider.enabled })}
                            >
                              {provider.enabled ? "Disable" : "Enable"}
                            </Button>
                          ) : null}
                          {provider.configured && manage ? (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="text-destructive"
                              onClick={() => remove.mutate(provider.id)}
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden /> Remove
                            </Button>
                          ) : null}
                          <a
                            href={provider.docs_url}
                            target="_blank"
                            rel="noreferrer"
                            className="ml-auto inline-flex items-center gap-1 text-[11px] text-muted hover:text-foreground"
                          >
                            Docs <ExternalLink className="h-3 w-3" aria-hidden />
                          </a>
                        </div>
                      </CardContent>
                    </Card>
                  );
                })}
              </div>
            </TabsContent>
          ))}
        </Tabs>
      )}

      <Dialog
        open={Boolean(active)}
        onOpenChange={(open) => {
          if (!open) setActive(null);
        }}
        title={active ? `Configure ${active.name}` : "Configure"}
        description="Values are encrypted on the server. Secrets are never sent back to the browser."
        footer={
          <>
            <Button variant="ghost" onClick={() => setActive(null)}>
              Cancel
            </Button>
            <Button
              onClick={() => active && configure.mutate({ provider: active.id, values: form })}
              loading={configure.isPending}
            >
              Save and verify
            </Button>
          </>
        }
      >
        {active ? (
          <div className="space-y-3">
            {active.fields.map((field) => (
              <Field key={field.name} label={field.label} hint={field.help} required={field.required}>
                {field.name === "model" || field.name === "binary" ? (
                  <Input
                    value={form[field.name] ?? ""}
                    placeholder={field.placeholder || active.values[field.name] || ""}
                    onChange={(event) => setForm((prev) => ({ ...prev, [field.name]: event.target.value }))}
                  />
                ) : (
                  <Input
                    type={field.secret ? "password" : "text"}
                    autoComplete="off"
                    value={form[field.name] ?? ""}
                    placeholder={active.values[field.name] ? `saved: ${active.values[field.name]}` : field.placeholder}
                    onChange={(event) => setForm((prev) => ({ ...prev, [field.name]: event.target.value }))}
                  />
                )}
              </Field>
            ))}
            <p className="text-[11px] text-muted-foreground">
              Leave a field empty to keep the saved value. Saving runs a live check before the status changes.
            </p>
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={Boolean(repoDialog)}
        onOpenChange={(open) => {
          if (!open) setRepoDialog(null);
        }}
        title={repoDialog ? `Scan ${repoDialog.full_name}` : "Scan repository"}
        description="VulnX downloads the default branch, then runs Gitleaks, Semgrep and OSV in the isolated worker."
        footer={
          <>
            <Button variant="ghost" onClick={() => setRepoDialog(null)}>
              Cancel
            </Button>
            <Button
              onClick={() => repoDialog && scanRepository.mutate({ id: repoDialog.id, attestation })}
              loading={scanRepository.isPending}
            >
              Confirm and scan
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field label="Authorization attestation" hint="Recorded in the audit trail with your account." required>
            <Input value={attestation} onChange={(event) => setAttestation(event.target.value)} />
          </Field>
          <Field label="Engines">
            <Select value="gitleaks,semgrep,osv" disabled>
              <option value="gitleaks,semgrep,osv">gitleaks, semgrep, osv</option>
            </Select>
          </Field>
          <p className="text-[11px] text-muted-foreground">
            A completed scan is not proof that the repository is secure. Secrets are reported redacted.
          </p>
        </div>
      </Dialog>
    </div>
  );
}
