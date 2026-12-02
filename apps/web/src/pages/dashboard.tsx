import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertOctagon,
  Boxes,
  CheckCircle2,
  FileSearch,
  Loader2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { DashboardData } from "@/lib/types";
import { formatDate, percent, relativeTime, titleCase } from "@/lib/utils";
import { PageError, PageLoader } from "@/components/layout";
import { PostureTrend, ScannerBars, SeverityDonut, type TrendPoint } from "@/components/charts";
import { SeverityBadge, StateBadge, RiskBadge } from "@/components/badges";
import { Button, Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, MetricCard, PageHeader, Progress, Table, TD, TH, THead, TBody, TR } from "@/components/ui";

export function DashboardPage() {
  const { can, activeMembership } = useAuth();
  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api.get<DashboardData>("/analytics/dashboard"),
    refetchInterval: 60000,
  });

  if (isLoading) return <PageLoader message="Loading security posture" />;
  if (error || !data) return <PageError error={error} />;

  const trend: TrendPoint[] = data.posture_trend.map((point) => ({
    date: point.date,
    label: point.label,
    critical: point.severity_counts.critical ?? 0,
    high: point.severity_counts.high ?? 0,
    medium: point.severity_counts.medium ?? 0,
    low: point.severity_counts.low ?? 0,
  }));
  const metrics = data.metrics;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={activeMembership?.organization_name}
        title="Security posture"
        description="Every number is read from persisted VulnX records. No demo or synthetic findings are used."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => void refetch()} loading={isFetching}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </Button>
            {can("assessments:create") ? (
              <Link to="/assessments?new=1">
                <Button size="sm">
                  <Radar className="h-3.5 w-3.5" /> New assessment
                </Button>
              </Link>
            ) : null}
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
        <MetricCard label="Critical" value={metrics.critical} tone="critical" icon={<AlertOctagon className="h-4 w-4" />} hint="Open findings" />
        <MetricCard label="High" value={metrics.high} tone="high" icon={<ShieldAlert className="h-4 w-4" />} hint="Open findings" />
        <MetricCard label="Medium" value={metrics.medium} tone="medium" icon={<ShieldAlert className="h-4 w-4" />} hint="Open findings" />
        <MetricCard label="Low" value={metrics.low} tone="low" icon={<ShieldAlert className="h-4 w-4" />} hint="Open findings" />
        <MetricCard label="Resolved" value={metrics.resolved} tone="success" icon={<CheckCircle2 className="h-4 w-4" />} hint="Fixed / accepted" />
        <MetricCard label="Assets" value={metrics.assets_total} icon={<Boxes className="h-4 w-4" />} hint={`${metrics.assets_verified} verified`} />
        <MetricCard label="Assessments" value={metrics.assessments_total} icon={<Radar className="h-4 w-4" />} hint="All time" />
        <MetricCard label="Running" value={metrics.assessments_running} icon={<Activity className="h-4 w-4" />} hint="In progress now" />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.6fr_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>Posture trend</CardTitle>
            <CardDescription>Findings per completed assessment, newest on the right. Stacked by severity.</CardDescription>
          </CardHeader>
          <CardContent>
            <PostureTrend data={trend} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Open severity distribution</CardTitle>
            <CardDescription>Current open findings across the organization.</CardDescription>
          </CardHeader>
          <CardContent>
            <SeverityDonut data={data.severity_distribution} />
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Recommended actions</CardTitle>
              <CardDescription>Highest contextual risk, not merely highest scanner severity.</CardDescription>
            </div>
            <Link to="/findings?open_only=1" className="text-[11px] text-primary no-underline hover:underline">All open findings</Link>
          </CardHeader>
          <CardContent className="px-0 py-0">
            {data.recommended_actions.length === 0 ? (
              <EmptyState
                icon={<ShieldCheck className="h-5 w-5" />}
                title="No open findings recorded"
                description="Run an assessment on a verified asset. An empty list is not proof that the application is secure."
                action={<Link to="/assessments"><Button size="sm" variant="outline">Go to assessments</Button></Link>}
              />
            ) : (
              <ul className="divide-y divide-border/60">
                {data.recommended_actions.map((item, index) => (
                  <li key={item.id} className="flex items-start gap-3 px-5 py-3">
                    <span className="mt-0.5 w-4 text-xs font-mono text-muted-foreground">{index + 1}</span>
                    <div className="min-w-0 flex-1">
                      <Link to={`/findings/${item.id}`} className="line-clamp-1 text-[13px] font-medium no-underline hover:text-primary">
                        {item.title}
                      </Link>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-muted-foreground">
                        <SeverityBadge severity={item.severity} />
                        <RiskBadge priority={item.risk_priority} score={item.risk_score} />
                        {item.cwe_id ? <span className="font-mono">{item.cwe_id}</span> : null}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Scanner reliability</CardTitle>
            <CardDescription>Completed vs failed jobs. Failures usually mean a missing engine or unreachable target.</CardDescription>
          </CardHeader>
          <CardContent>
            <ScannerBars data={data.scanner_success} />
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Recently discovered</CardTitle>
              <CardDescription>Newest findings across all assets.</CardDescription>
            </div>
            <Link to="/findings" className="text-[11px] text-primary no-underline hover:underline">Open vulnerability list</Link>
          </CardHeader>
          {data.recent_findings.length === 0 ? (
            <EmptyState icon={<FileSearch className="h-5 w-5" />} title="No findings yet" description="Once an assessment completes, findings appear here with evidence." />
          ) : (
            <Table>
              <THead>
                <TR><TH>Finding</TH><TH>Severity</TH><TH>Status</TH><TH>Seen</TH></TR>
              </THead>
              <TBody>
                {data.recent_findings.map((finding) => (
                  <TR key={finding.id}>
                    <TD>
                      <Link to={`/findings/${finding.id}`} className="line-clamp-1 text-[12px] font-medium no-underline hover:text-primary">
                        {finding.title}
                      </Link>
                      <span className="text-[10px] text-muted-foreground">{finding.risk_priority} priority · {finding.risk_score}/100</span>
                    </TD>
                    <TD><SeverityBadge severity={finding.severity} /></TD>
                    <TD><span className="text-[11px] text-muted">{titleCase(finding.status)}</span></TD>
                    <TD><span className="text-[10px] text-muted-foreground">{relativeTime(finding.created_at)}</span></TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Assessment history</CardTitle>
              <CardDescription>Last completed or failed assessments.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {data.recent_assessments.length === 0 ? (
                <p className="py-3 text-center text-xs text-muted-foreground">No assessments have finished yet.</p>
              ) : (
                data.recent_assessments.map((assessment) => (
                  <Link key={assessment.id} to={`/assessments/${assessment.id}`} className="block rounded-md border border-border bg-[#060d18] p-3 no-underline transition-colors hover:border-primary/40">
                    <div className="flex items-center justify-between gap-2">
                      <span className="line-clamp-1 text-xs font-medium">{assessment.name}</span>
                      <StateBadge state={assessment.state} />
                    </div>
                    <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted-foreground">
                      <span>{titleCase(assessment.profile)} · {formatDate(assessment.finished_at, false)}</span>
                      <span className="flex gap-1.5">
                        {(["critical", "high", "medium"] as const).map((severity) =>
                          assessment.severity_counts[severity] ? (
                            <span key={severity} className={`text-severity-${severity}`}>{assessment.severity_counts[severity]} {severity[0].toUpperCase()}</span>
                          ) : null,
                        )}
                      </span>
                    </div>
                  </Link>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Team activity</CardTitle>
              <CardDescription>Organization audit events.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {data.team_activity.length === 0 ? <p className="text-xs text-muted-foreground">No activity recorded yet.</p> : null}
              {data.team_activity.slice(0, 6).map((activity) => (
                <div key={activity.id} className="flex items-start justify-between gap-2 text-[11px]">
                  <div className="min-w-0">
                    <p className="truncate text-muted">{titleCase(activity.action.replace(/\./g, " "))}</p>
                    <p className="text-[10px] text-muted-foreground">{activity.actor} · {relativeTime(activity.created_at)}</p>
                  </div>
                  <Loader2 className="mt-0.5 hidden" />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Data quality</CardTitle>
          <CardDescription>{data.data_quality.basis} · {data.data_quality.window}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 sm:grid-cols-3">
          {data.data_quality.notes.map((note) => (
            <p key={note} className="rounded-md border border-border bg-[#060d18] p-2.5 text-[11px] leading-relaxed text-muted-foreground">{note}</p>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
