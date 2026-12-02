import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, CheckCheck } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, queryString } from "@/lib/api";
import type { Notification, Page, Preferences } from "@/lib/types";
import { relativeTime, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, Field, PageHeader, Select, Switch } from "@/components/ui";

const EVENT_TYPES = [
  ["finding.critical", "Critical findings"],
  ["assessment.completed", "Assessment completed"],
  ["assessment.failed", "Assessment failed"],
  ["finding.assigned", "New assignment"],
  ["remediation.due", "Remediation deadlines"],
  ["retest.completed", "Retest results"],
  ["subscription.changed", "Subscription changes"],
  ["auth.security_event", "Security events"],
];

export function NotificationsPage() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [page, setPage] = useState(1);

  const list = useQuery({
    queryKey: ["notifications", "page", unreadOnly, page],
    queryFn: () => api.get<Page<Notification>>(`/notifications${queryString({ unread_only: unreadOnly, page, size: 25 })}`),
  });
  const preferences = useQuery({ queryKey: ["notifications", "preferences"], queryFn: () => api.get<Preferences>("/notifications/preferences") });

  const markRead = useMutation({
    mutationFn: (id: string) => api.post(`/notifications/${id}/read`),
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey: ["notifications"] }); },
  });
  const markAll = useMutation({
    mutationFn: () => api.post("/notifications/read-all"),
    onSuccess: () => { toast.success("All notifications marked read"); void queryClient.invalidateQueries({ queryKey: ["notifications"] }); },
  });
  const savePreferences = useMutation({
    mutationFn: (value: Preferences) => api.put("/notifications/preferences", value),
    onSuccess: () => {
      toast.success("Notification preferences saved");
      void queryClient.invalidateQueries({ queryKey: ["notifications", "preferences"] });
    },
    onError: (error) => toast.error(error instanceof ApiError ? error.message : "Could not save preferences"),
  });

  const update = (patch: Partial<Preferences>) => {
    if (!preferences.data) return;
    savePreferences.mutate({ ...preferences.data, ...patch });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Stay informed"
        title="Notifications"
        description="In-app, email, push and webhook delivery for findings, assessments and account security events."
        actions={<Button size="sm" variant="outline" onClick={() => markAll.mutate()} loading={markAll.isPending}><CheckCheck className="h-3.5 w-3.5" /> Mark all read</Button>}
      />

      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div><CardTitle>Inbox</CardTitle><CardDescription>Newest first. The badge in the top bar reflects unread items.</CardDescription></div>
            <label className="flex items-center gap-2 text-[11px] text-muted"><input type="checkbox" checked={unreadOnly} onChange={(event) => { setUnreadOnly(event.target.checked); setPage(1); }} /> Unread only</label>
          </CardHeader>
          {list.isLoading ? <PageLoader message="Loading notifications" /> : null}
          {list.error ? <PageError error={list.error} /> : null}
          {list.data?.items.length === 0 ? <EmptyState icon={<Bell className="h-5 w-5" />} title="No notifications" description="Critical findings, completed scans and security events will appear here." /> : null}
          {list.data?.items.length ? (
            <div className="divide-y divide-border/60">
              {list.data.items.map((notification) => (
                <button
                  key={notification.id}
                  className="flex w-full items-start gap-3 px-5 py-3 text-left hover:bg-raised/40"
                  onClick={() => {
                    if (!notification.read_at) markRead.mutate(notification.id);
                    if (notification.link) navigate(notification.link);
                  }}
                >
                  <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${notification.read_at ? "bg-border" : "bg-primary"}`} aria-hidden />
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium">{notification.title}</span>
                      <span className="rounded border border-border px-1 py-0.5 text-[9px] uppercase tracking-wide text-muted-foreground">{titleCase(notification.severity)}</span>
                    </span>
                    <span className="mt-0.5 block text-[11px] text-muted">{notification.body}</span>
                    <span className="mt-1 block text-[9px] text-muted-foreground">{titleCase(notification.type)} · {relativeTime(notification.created_at)}</span>
                  </span>
                </button>
              ))}
            </div>
          ) : null}
          <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
            <span>{list.data?.total ?? 0} notifications</span>
            <div className="flex gap-1">
              <Button size="sm" variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
              <Button size="sm" variant="ghost" disabled={(list.data?.items.length ?? 0) < 25} onClick={() => setPage(page + 1)}>Next</Button>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader><CardTitle>Preferences</CardTitle><CardDescription>Applies to this organization membership. Critical security events may still be delivered.</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            {preferences.isLoading ? <PageLoader message="Loading preferences" /> : null}
            {preferences.data ? (
              <>
                <Switch checked={preferences.data.in_app} onCheckedChange={(value) => update({ in_app: value })} label="In-app notifications" />
                <Switch checked={preferences.data.email} onCheckedChange={(value) => update({ email: value })} label="Email notifications" />
                <Switch checked={preferences.data.push} onCheckedChange={(value) => update({ push: value })} label="Push notifications (mobile)" />
                <Field label="Minimum severity">
                  <Select value={preferences.data.min_severity} onChange={(event) => update({ min_severity: event.target.value as Preferences["min_severity"] })}>
                    {["critical", "high", "medium", "low", "info"].map((severity) => <option key={severity} value={severity}>{titleCase(severity)}</option>)}
                  </Select>
                </Field>
                <div>
                  <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground">Event types</p>
                  <div className="space-y-1.5">
                    {EVENT_TYPES.map(([value, label]) => {
                      const checked = preferences.data.event_types.includes(value);
                      return (
                        <label key={value} className="flex items-center gap-2 text-xs text-muted">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(event) => {
                              const next = event.target.checked
                                ? [...preferences.data.event_types, value]
                                : preferences.data.event_types.filter((item) => item !== value);
                              update({ event_types: next });
                            }}
                          />
                          {label}
                        </label>
                      );
                    })}
                  </div>
                </div>
                <p className="text-[10px] text-muted-foreground">Saving applies immediately; toggling a preference persists the change.</p>
              </>
            ) : null}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
