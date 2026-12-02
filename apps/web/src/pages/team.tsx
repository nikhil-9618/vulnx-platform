import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, UserPlus, Users } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Member, Organization } from "@/lib/types";
import { formatDate, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, EmptyState, Field, Input, PageHeader, Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";

interface Invitation {
  id: string;
  email: string;
  role: string;
  expires_at: string;
  accept_url?: string | null;
}

const ASSIGNABLE = ["owner", "security_admin", "analyst", "developer", "auditor"];

export function TeamPage() {
  const { can, user } = useAuth();
  const queryClient = useQueryClient();
  const [inviteOpen, setInviteOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("developer");
  const [issued, setIssued] = useState<Invitation | null>(null);

  const organization = useQuery({ queryKey: ["organization", "current"], queryFn: () => api.get<{ organization: Organization; role: string; role_label: string }>("/organizations/current") });
  const members = useQuery({ queryKey: ["members"], queryFn: () => api.get<Member[]>("/organizations/current/members") });
  const invitations = useQuery({ queryKey: ["invitations"], queryFn: () => api.get<Invitation[]>("/organizations/current/invitations"), enabled: can("members:manage") });

  const invite = useMutation({
    mutationFn: () => api.post<Invitation>("/organizations/current/invitations", { email, role }),
    onSuccess: (invitation) => {
      setIssued(invitation);
      toast.success("Invitation created");
      void queryClient.invalidateQueries({ queryKey: ["invitations"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not send invitation"),
  });
  const changeRole = useMutation({
    mutationFn: ({ memberId, nextRole }: { memberId: string; nextRole: string }) => api.patch(`/organizations/current/members/${memberId}`, { role: nextRole }),
    onSuccess: () => {
      toast.success("Role updated");
      void queryClient.invalidateQueries({ queryKey: ["members"] });
      void queryClient.invalidateQueries({ queryKey: ["organization", "current"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not change role"),
  });
  const removeMember = useMutation({
    mutationFn: (memberId: string) => api.del(`/organizations/current/members/${memberId}`),
    onSuccess: () => {
      toast.success("Member removed");
      void queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not remove member"),
  });

  if (members.isLoading || organization.isLoading) return <PageLoader message="Loading team" />;
  if (members.error || organization.error) return <PageError error={members.error ?? organization.error} />;

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={organization.data?.organization.name}
        title="Team"
        description="Roles are enforced on the backend. Owners and security admins control who can create assets, approve testing scope and view findings."
        actions={can("members:manage") ? <Button size="sm" onClick={() => { setIssued(null); setEmail(""); setInviteOpen(true); }}><UserPlus className="h-3.5 w-3.5" /> Invite member</Button> : undefined}
      />

      <Card>
        <CardHeader><CardTitle>Members ({members.data?.length ?? 0})</CardTitle><CardDescription>Seat usage counts active members against your plan limit.</CardDescription></CardHeader>
        {members.data?.length ? (
          <Table>
            <THead><TR><TH>Member</TH><TH>Role</TH><TH>Joined</TH><TH /></TR></THead>
            <TBody>{members.data.map((member) => (
              <TR key={member.id}>
                <TD>
                  <p className="text-xs font-medium">{member.full_name}{member.user_id === user?.id ? <span className="ml-1 text-[9px] text-primary">(you)</span> : null}</p>
                  <p className="text-[10px] text-muted-foreground">{member.email}</p>
                </TD>
                <TD>
                  {can("members:manage") && member.user_id !== user?.id ? (
                    <Select
                      value={member.role}
                      className="h-7 w-40 text-[11px]"
                      onChange={(event) => changeRole.mutate({ memberId: member.id, nextRole: event.target.value })}
                      aria-label={`Role for ${member.full_name}`}
                    >
                      {ASSIGNABLE.map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
                    </Select>
                  ) : <Badge className="border-border bg-raised">{titleCase(member.role)}</Badge>}
                </TD>
                <TD><span className="text-[10px] text-muted-foreground">{formatDate(member.created_at, false)}</span></TD>
                <TD className="text-right">
                  {can("members:manage") && member.user_id !== user?.id ? (
                    <Button size="sm" variant="ghost" onClick={() => { if (window.confirm(`Remove ${member.full_name} from the organization?`)) removeMember.mutate(member.id); }}>Remove</Button>
                  ) : null}
                </TD>
              </TR>
            ))}</TBody>
          </Table>
        ) : <EmptyState icon={<Users className="h-5 w-5" />} title="Only you so far" description="Invite security engineers, developers and auditors to collaborate." />}
      </Card>

      {can("members:manage") ? (
        <Card>
          <CardHeader><CardTitle>Pending invitations</CardTitle><CardDescription>Invitation links expire automatically. Only the invited email can accept.</CardDescription></CardHeader>
          {invitations.data?.length ? (
            <div className="divide-y divide-border/60">
              {invitations.data.map((invitation) => (
                <div key={invitation.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs">
                  <div>
                    <p className="flex items-center gap-1.5 font-medium"><Mail className="h-3 w-3 text-muted-foreground" /> {invitation.email}</p>
                    <p className="text-[10px] text-muted-foreground">{titleCase(invitation.role)} · expires {formatDate(invitation.expires_at, false)}</p>
                  </div>
                  {invitation.accept_url ? (
                    <Button size="sm" variant="outline" onClick={() => { void navigator.clipboard.writeText(invitation.accept_url ?? ""); toast.success("Invite link copied"); }}>Copy link</Button>
                  ) : <Badge>Sent</Badge>}
                </div>
              ))}
            </div>
          ) : <EmptyState title="No pending invitations" description="Invitations appear here until they are accepted or expire." icon={<Mail className="h-5 w-5" />} />}
        </Card>
      ) : null}

      <Dialog
        open={inviteOpen}
        onOpenChange={setInviteOpen}
        title="Invite a teammate"
        description="They receive an email invitation and must accept it while signed in with this address."
        footer={issued ? <Button onClick={() => setInviteOpen(false)}>Done</Button> : <><Button variant="ghost" onClick={() => setInviteOpen(false)}>Cancel</Button><Button loading={invite.isPending} disabled={!email.includes("@")} onClick={() => invite.mutate()}>Send invitation</Button></>}
      >
        {issued ? (
          <div className="space-y-3 text-sm">
            <p className="text-muted">Invitation created for <strong className="text-foreground">{issued.email}</strong> as {titleCase(issued.role)}.</p>
            {issued.accept_url ? (
              <div className="space-y-2">
                <p className="text-[11px] text-muted-foreground">Email delivery may be unconfigured in this environment. Share this single-use link directly:</p>
                <Input readOnly value={issued.accept_url} className="text-[10px]" onFocus={(event) => event.target.select()} />
                <Button size="sm" variant="outline" onClick={() => { void navigator.clipboard.writeText(issued.accept_url ?? ""); toast.success("Copied"); }}>Copy link</Button>
              </div>
            ) : <p className="text-[11px] text-muted-foreground">An email invitation has been queued for delivery.</p>}
          </div>
        ) : (
          <div className="space-y-3">
            <Field label="Email" required><Input type="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="developer@company.com" /></Field>
            <Field label="Role">
              <Select value={role} onChange={(event) => setRole(event.target.value)}>
                {ASSIGNABLE.filter((item) => item !== "owner").map((item) => <option key={item} value={item}>{titleCase(item)}</option>)}
              </Select>
            </Field>
            <p className="text-[10px] leading-relaxed text-muted-foreground">Developers see assigned project findings and can comment or propose remediation. Analysts can triage. Security admins can approve testing scope, but never their own request.</p>
          </div>
        )}
      </Dialog>
    </div>
  );
}
