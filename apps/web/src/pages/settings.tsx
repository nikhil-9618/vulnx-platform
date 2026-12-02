import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Laptop, ShieldCheck, UserRound } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Organization } from "@/lib/types";
import { formatDate, titleCase } from "@/lib/utils";
import { PageLoader } from "@/components/layout";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Field, Input, PageHeader, SuccessNote, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";

interface MfaSetup {
  secret: string;
  otpauth_uri: string;
  recovery_codes: string[];
}

interface Session {
  id: string;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
  expires_at: string;
  current: boolean;
}

export function SettingsPage() {
  const { user, refresh, activeMembership } = useAuth();
  const queryClient = useQueryClient();
  const [profile, setProfile] = useState({ full_name: user?.full_name ?? "", job_title: user?.job_title ?? "" });
  const [password, setPassword] = useState({ current_password: "", new_password: "" });
  const [mfaSetup, setMfaSetup] = useState<MfaSetup | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [disable, setDisable] = useState({ password: "", code: "" });
  const [org, setOrg] = useState({ name: "", data_retention_days: 365 });

  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api.get<Session[]>("/auth/sessions") });
  const organization = useQuery({ queryKey: ["organization", "current"], queryFn: () => api.get<{ organization: Organization; role_label: string; permissions: string[] }>("/organizations/current") });

  const saveProfile = useMutation({
    mutationFn: () => api.patch("/auth/me", { full_name: profile.full_name, job_title: profile.job_title || null }),
    onSuccess: async () => { toast.success("Profile updated"); await refresh(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update profile"),
  });
  const changePassword = useMutation({
    mutationFn: () => api.post("/auth/password/change", password),
    onSuccess: () => { setPassword({ current_password: "", new_password: "" }); toast.success("Password changed", { description: "Other sessions were revoked by the server." }); void queryClient.invalidateQueries({ queryKey: ["sessions"] }); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not change password"),
  });
  const startMfa = useMutation({
    mutationFn: () => api.post<MfaSetup>("/auth/mfa/setup"),
    onSuccess: (data) => setMfaSetup(data),
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not start MFA setup"),
  });
  const enableMfa = useMutation({
    mutationFn: () => api.post("/auth/mfa/enable", { code: mfaCode }),
    onSuccess: async () => { setMfaSetup(null); setMfaCode(""); toast.success("MFA enabled"); await refresh(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Invalid code"),
  });
  const disableMfa = useMutation({
    mutationFn: () => api.post("/auth/mfa/disable", { password: disable.password, code: disable.code || undefined }),
    onSuccess: async () => { setDisable({ password: "", code: "" }); toast.success("MFA disabled"); await refresh(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not disable MFA"),
  });
  const revoke = useMutation({
    mutationFn: (sessionId: string) => api.del(`/auth/sessions/${sessionId}`),
    onSuccess: () => { toast.success("Session revoked"); void queryClient.invalidateQueries({ queryKey: ["sessions"] }); },
  });
  const resend = useMutation({
    mutationFn: () => api.post("/auth/email/resend"),
    onSuccess: () => toast.success("Verification email queued"),
  });
  const saveOrg = useMutation({
    mutationFn: () => api.patch("/organizations/current", org),
    onSuccess: () => { toast.success("Organization updated"); void queryClient.invalidateQueries({ queryKey: ["organization", "current"] }); void refresh(); },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not update organization"),
  });

  if (!user) return <PageLoader />;

  return (
    <div className="space-y-5">
      <PageHeader eyebrow={activeMembership?.organization_name} title="Settings" description="Account security, sessions and organization configuration." />

      <Tabs defaultValue="profile">
        <TabsList><TabsTrigger value="profile">Profile</TabsTrigger><TabsTrigger value="security">Security</TabsTrigger><TabsTrigger value="sessions">Sessions</TabsTrigger><TabsTrigger value="organization">Organization</TabsTrigger></TabsList>

        <TabsContent value="profile">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Your profile</CardTitle><CardDescription>Visible to teammates on comments and audit entries.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <Field label="Full name"><Input value={profile.full_name} onChange={(event) => setProfile({ ...profile, full_name: event.target.value })} /></Field>
                <Field label="Job title"><Input value={profile.job_title} onChange={(event) => setProfile({ ...profile, job_title: event.target.value })} placeholder="Application Security Engineer" /></Field>
                <Field label="Email"><Input value={user.email} readOnly disabled /></Field>
                <Button size="sm" loading={saveProfile.isPending} disabled={profile.full_name.length < 2} onClick={() => saveProfile.mutate()}>Save profile</Button>
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Email verification</CardTitle><CardDescription>Verification is required for invitations and security notifications.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <p className="flex items-center gap-2 text-xs">{user.is_email_verified ? <Badge className="border-emerald-500/40 bg-emerald-500/10 text-emerald-300">Verified</Badge> : <Badge className="border-amber-500/40 bg-amber-500/10 text-amber-300">Not verified</Badge>} {user.email}</p>
                {!user.is_email_verified ? <Button size="sm" variant="outline" loading={resend.isPending} onClick={() => resend.mutate()}>Resend verification email</Button> : null}
                <div className="border-t border-border pt-3">
                  <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Platform role</p>
                  <p className="mt-1 text-xs">{user.is_platform_admin ? "Platform Super Admin" : "Customer user"}</p>
                  <p className="mt-2 text-[10px] uppercase tracking-wider text-muted-foreground">Organization role</p>
                  <p className="mt-1 text-xs">{activeMembership ? titleCase(activeMembership.role) : "—"}</p>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="security">
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader><CardTitle>Password</CardTitle><CardDescription>At least 12 characters with three character classes. Changing it revokes other sessions.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <Field label="Current password"><Input type="password" autoComplete="current-password" value={password.current_password} onChange={(event) => setPassword({ ...password, current_password: event.target.value })} /></Field>
                <Field label="New password"><Input type="password" autoComplete="new-password" value={password.new_password} onChange={(event) => setPassword({ ...password, new_password: event.target.value })} /></Field>
                <Button size="sm" loading={changePassword.isPending} disabled={password.new_password.length < 12 || !password.current_password} onClick={() => changePassword.mutate()}>Change password</Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader><CardTitle>Multi-factor authentication</CardTitle><CardDescription>TOTP authenticator app. Recovery codes are shown once.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                {user.mfa_enabled ? (
                  <>
                    <SuccessNote>MFA is enabled for your account.</SuccessNote>
                    <div className="border-t border-border pt-3">
                      <p className="mb-2 text-[11px] font-medium text-red-300">Disable MFA</p>
                      <div className="space-y-2">
                        <Field label="Password"><Input type="password" value={disable.password} onChange={(event) => setDisable({ ...disable, password: event.target.value })} /></Field>
                        <Field label="Current TOTP code"><Input value={disable.code} onChange={(event) => setDisable({ ...disable, code: event.target.value })} inputMode="numeric" /></Field>
                        <Button size="sm" variant="outline" loading={disableMfa.isPending} onClick={() => disableMfa.mutate()}>Disable MFA</Button>
                      </div>
                    </div>
                  </>
                ) : mfaSetup ? (
                  <div className="space-y-3">
                    <p className="text-[11px] text-muted">Scan this URI with your authenticator app, or enter the secret manually.</p>
                    <Code>{mfaSetup.otpauth_uri}</Code>
                    <div><p className="text-[10px] uppercase tracking-wider text-muted-foreground">Manual secret</p><Code>{mfaSetup.secret}</Code></div>
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">Recovery codes (store offline)</p>
                      <div className="mt-1 grid grid-cols-2 gap-1">{mfaSetup.recovery_codes.map((code) => <code key={code} className="rounded border border-border bg-[#050b16] px-1.5 py-1 font-mono text-[10px]">{code}</code>)}</div>
                    </div>
                    <Field label="6-digit code"><Input value={mfaCode} onChange={(event) => setMfaCode(event.target.value)} inputMode="numeric" autoComplete="one-time-code" /></Field>
                    <Button size="sm" loading={enableMfa.isPending} disabled={mfaCode.length < 6} onClick={() => enableMfa.mutate()}>Enable MFA</Button>
                  </div>
                ) : (
                  <>
                    <p className="text-xs text-muted">Protect your account with a time-based one-time password. This is strongly recommended for owners and security admins.</p>
                    <Button size="sm" onClick={() => startMfa.mutate()} loading={startMfa.isPending}><KeyRound className="h-3.5 w-3.5" /> Set up MFA</Button>
                  </>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="sessions">
          <Card>
            <CardHeader><CardTitle>Active sessions</CardTitle><CardDescription>Refresh-token sessions with rotation and reuse detection. Revoke anything you do not recognize.</CardDescription></CardHeader>
            <CardContent className="space-y-2">
              {sessions.isLoading ? <PageLoader message="Loading sessions" /> : null}
              {sessions.data?.map((session) => (
                <div key={session.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-[#060d18] p-3 text-xs">
                  <div className="flex items-start gap-2">
                    <Laptop className="mt-0.5 h-3.5 w-3.5 text-muted-foreground" />
                    <div>
                      <p className="font-medium">{session.current ? "This device" : session.user_agent ?? "Unknown client"}</p>
                      <p className="text-[10px] text-muted-foreground">{session.ip_address ?? "IP unavailable"} · started {formatDate(session.created_at)} · expires {formatDate(session.expires_at, false)}</p>
                    </div>
                  </div>
                  {!session.current ? <Button size="sm" variant="ghost" onClick={() => revoke.mutate(session.id)} loading={revoke.isPending}>Revoke</Button> : <Badge className="border-primary/40 text-primary">Current</Badge>}
                </div>
              ))}
              {sessions.data?.length === 0 ? <p className="text-xs text-muted-foreground">No active sessions reported.</p> : null}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="organization">
          <Card>
            <CardHeader><CardTitle>Organization settings</CardTitle><CardDescription>Retention applies to stored reports and evidence; audit records follow their own retention policy.</CardDescription></CardHeader>
            <CardContent className="space-y-3">
              {organization.isLoading ? <PageLoader message="Loading organization" /> : null}
              {organization.data ? (
                <>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="Name"><Input value={org.name || organization.data.organization.name} onChange={(event) => setOrg({ ...org, name: event.target.value })} /></Field>
                    <Field label="Data retention (days)" hint="30–3650 days."><Input type="number" min={30} max={3650} value={org.data_retention_days} onChange={(event) => setOrg({ ...org, data_retention_days: Number(event.target.value) })} /></Field>
                  </div>
                  <p className="text-[10px] text-muted-foreground">Slug: {organization.data.organization.slug} · Plan: {organization.data.organization.plan_code} · Your role: {organization.data.role_label}</p>
                  <Button size="sm" loading={saveOrg.isPending} disabled={!organization.data.permissions.includes("org:update")} onClick={() => saveOrg.mutate()}>Save organization</Button>
                  {!organization.data.permissions.includes("org:update") ? <p className="text-[10px] text-amber-300">Your role cannot change organization settings.</p> : null}
                </>
              ) : null}
              <div className="flex items-start gap-2 border-t border-border pt-3 text-[10px] text-muted-foreground">
                <ShieldCheck className="mt-0.5 h-3 w-3 shrink-0 text-emerald-400" /> Tenant isolation is enforced server-side from your verified membership, never from a browser-supplied organization ID.
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Card>
        <CardHeader><CardTitle>Role permissions</CardTitle><CardDescription>What your current organization role can do. The backend enforces these on every request.</CardDescription></CardHeader>
        <CardContent className="flex flex-wrap gap-1.5">
          {(organization.data?.permissions ?? []).map((permission) => <span key={permission} className="rounded border border-border bg-[#060d18] px-1.5 py-0.5 font-mono text-[9px] text-muted">{permission}</span>)}
          {!organization.data ? <p className="text-xs text-muted-foreground">Load an organization to see permissions.</p> : null}
        </CardContent>
      </Card>
      <div className="flex items-center gap-2 text-[10px] text-muted-foreground"><UserRound className="h-3 w-3" /> Profile changes are audited. Email address changes require a separate verification flow.</div>
    </div>
  );
}
