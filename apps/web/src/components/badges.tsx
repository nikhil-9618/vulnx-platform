import type { Severity } from "@/lib/types";
import { cn, titleCase } from "@/lib/utils";
import { Badge } from "./ui";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "border-red-500/40 bg-red-500/10 text-red-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  low: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  info: "border-slate-500/40 bg-slate-500/10 text-slate-300",
};

export function SeverityBadge({ severity, className }: { severity: Severity | string; className?: string }) {
  return <Badge className={cn(SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.info, className)}>{severity}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  const tone =
    status === "resolved" || status === "fixed"
      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
      : status === "false_positive" || status === "accepted_risk"
        ? "border-slate-500/40 bg-slate-500/10 text-slate-300"
        : status === "confirmed" || status === "in_progress"
          ? "border-sky-500/40 bg-sky-500/10 text-sky-300"
          : status === "retest_required"
            ? "border-violet-500/40 bg-violet-500/10 text-violet-300"
            : "border-border bg-raised text-muted";
  return <Badge className={tone}>{titleCase(status)}</Badge>;
}

export function StateBadge({ state }: { state: string }) {
  const styles: Record<string, string> = {
    completed: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    running: "border-sky-500/40 bg-sky-500/10 text-sky-300",
    queued: "border-indigo-500/40 bg-indigo-500/10 text-indigo-300",
    pending: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    authorization_required: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    failed: "border-red-500/40 bg-red-500/10 text-red-300",
    cancelled: "border-slate-500/40 bg-slate-500/10 text-slate-400",
    ready: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  };
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide", styles[state] ?? "border-border bg-raised text-muted")}>
      {state === "running" ? <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden /> : null}
      {titleCase(state)}
    </span>
  );
}

export function RiskBadge({ priority, score }: { priority: string; score?: number }) {
  const styles: Record<string, string> = {
    immediate: "border-red-500/50 bg-red-500/10 text-red-300",
    high: "border-orange-500/40 bg-orange-500/10 text-orange-300",
    medium: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    low: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  };
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide", styles[priority] ?? "border-border bg-raised text-muted")}>
      {priority}
      {typeof score === "number" ? <span className="font-mono opacity-80">{score}</span> : null}
    </span>
  );
}

export function VerificationBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    verified: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
    pending: "border-amber-500/40 bg-amber-500/10 text-amber-300",
    unverified: "border-slate-500/40 bg-slate-500/10 text-slate-300",
    failed: "border-red-500/40 bg-red-500/10 text-red-300",
  };
  return <Badge className={styles[status] ?? styles.unverified}>{titleCase(status)}</Badge>;
}

export function AssetTypeBadge({ type }: { type: string }) {
  return <Badge className="border-border bg-raised text-muted">{type}</Badge>;
}
