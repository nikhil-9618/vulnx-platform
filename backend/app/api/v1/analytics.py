"""Analytics computed exclusively from persisted records."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from app.core.constants import OPEN_STATES, RESOLVED_STATES, Severity
from app.core.deps import OrgContext, require
from app.models import Asset, Assessment, AuditLog, Finding, Project, ScanJob, User
from app.services.access import visible_project_ids

router = APIRouter(prefix="/analytics", tags=["analytics"])

FIXED_STATES = {"fixed", "resolved"}


def _severity_counts(rows) -> dict[str, int]:  # noqa: ANN001
    counts = {severity.value: 0 for severity in Severity}
    for severity, count in rows:
        counts[severity] = int(count)
    return counts


def _window(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=max(1, min(days, 365)))


@router.get("/dashboard")
def dashboard(ctx: OrgContext = Depends(require("analytics:read"))):
    db, org_id = ctx.db, ctx.org_id
    project_ids = visible_project_ids(ctx)

    def asset_scope(stmt):  # noqa: ANN001, ANN202
        if project_ids is None:
            return stmt
        return stmt.where((Asset.project_id.in_(project_ids)) | (Asset.project_id.is_(None)))

    assets_total = db.execute(asset_scope(select(func.count(Asset.id)).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None)))).scalar_one()
    assets_verified = db.execute(
        asset_scope(select(func.count(Asset.id)).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None), Asset.verification_status == "verified"))
    ).scalar_one()
    assessments_total = db.execute(select(func.count(Assessment.id)).where(Assessment.organization_id == org_id)).scalar_one()
    running = db.execute(
        select(func.count(Assessment.id)).where(Assessment.organization_id == org_id, Assessment.state == "running")
    ).scalar_one()
    open_counts = _severity_counts(
        db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.organization_id == org_id, Finding.status.in_([s.value for s in OPEN_STATES]))
            .group_by(Finding.severity)
        ).all()
    )
    resolved_total = db.execute(
        select(func.count(Finding.id)).where(
            Finding.organization_id == org_id, Finding.status.in_([s.value for s in RESOLVED_STATES])
        )
    ).scalar_one()

    history = db.execute(
        select(Assessment).where(Assessment.organization_id == org_id, Assessment.state.in_(["completed", "failed"]))
        .order_by(Assessment.finished_at.desc()).limit(12)
    ).scalars().all()
    posture_trend = [
        {
            "date": (a.finished_at or a.created_at).date().isoformat(),
            "label": a.name[:40],
            "assessment_id": a.id,
            "state": a.state,
            "severity_counts": (a.summary or {}).get("severity_counts", {}),
        }
        for a in reversed(history)
    ]
    recent_assessments = [
        {
            "id": a.id, "name": a.name, "state": a.state, "profile": a.profile,
            "finished_at": a.finished_at, "severity_counts": (a.summary or {}).get("severity_counts", {}),
        }
        for a in history[:6]
    ]
    recent_findings = [
        {
            "id": f.id, "title": f.title, "severity": f.severity, "status": f.status,
            "risk_score": f.risk_score, "risk_priority": f.risk_priority, "created_at": f.created_at,
            "asset_id": f.asset_id, "project_id": f.project_id,
        }
        for f in db.execute(
            select(Finding).where(Finding.organization_id == org_id).order_by(Finding.first_seen_at.desc()).limit(8)
        ).scalars()
    ]
    recommended = [
        {
            "id": f.id, "title": f.title, "severity": f.severity, "asset_id": f.asset_id,
            "risk_score": f.risk_score, "risk_priority": f.risk_priority, "cwe_id": f.cwe_id,
        }
        for f in db.execute(
            select(Finding).where(
                Finding.organization_id == org_id, Finding.status.in_([s.value for s in OPEN_STATES])
            ).order_by(Finding.risk_score.desc()).limit(6)
        ).scalars()
    ]
    activity_rows = db.execute(
        select(AuditLog, User).outerjoin(User, User.id == AuditLog.actor_id)
        .where(AuditLog.organization_id == org_id).order_by(AuditLog.created_at.desc()).limit(12)
    ).all()
    team_activity = [
        {
            "id": log.id, "action": log.action, "entity_type": log.entity_type, "entity_id": log.entity_id,
            "actor": user.full_name if user else (log.actor_email or "System"), "created_at": log.created_at,
        }
        for log, user in activity_rows
    ]
    scanner_rows = db.execute(
        select(ScanJob.engine, ScanJob.state, func.count(ScanJob.id)).where(ScanJob.organization_id == org_id).group_by(ScanJob.engine, ScanJob.state)
    ).all()
    scanner_success = []
    for engine in sorted({row[0] for row in scanner_rows}):
        completed = sum(int(count) for eng, state, count in scanner_rows if eng == engine and state == "completed")
        failed = sum(int(count) for eng, state, count in scanner_rows if eng == engine and state == "failed")
        total = completed + failed
        scanner_success.append(
            {"engine": engine, "completed": completed, "failed": failed, "success_rate": round(completed / total, 3) if total else None}
        )

    return {
        "metrics": {
            "assets_total": int(assets_total),
            "assets_verified": int(assets_verified),
            "assessments_total": int(assessments_total),
            "assessments_running": int(running),
            "critical": open_counts["critical"],
            "high": open_counts["high"],
            "medium": open_counts["medium"],
            "low": open_counts["low"],
            "info": open_counts["info"],
            "resolved": int(resolved_total),
            "open_total": sum(open_counts.values()),
        },
        "severity_distribution": open_counts,
        "posture_trend": posture_trend,
        "recent_assessments": recent_assessments,
        "recent_findings": recent_findings,
        "recommended_actions": recommended,
        "team_activity": team_activity,
        "scanner_success": scanner_success,
        "data_quality": {
            "basis": "persisted VulnX records only",
            "window": "all time for counters; last 12 finished assessments for trend",
            "notes": [
                "No data is synthesised or interpolated.",
                "Assets that are unverified or never scanned contribute only to inventory counts.",
                "Resolved counts include fixed, resolved, false-positive and accepted-risk findings.",
            ],
        },
    }


@router.get("/overview")
def overview(
    days: int = Query(default=30, ge=1, le=365),
    project_id: str | None = None,
    asset_id: str | None = None,
    severity: str | None = None,
    engine: str | None = None,
    ctx: OrgContext = Depends(require("analytics:read")),
):
    db, org_id = ctx.db, ctx.org_id
    since = _window(days)
    base = select(Finding).where(Finding.organization_id == org_id)
    if project_id:
        base = base.where(Finding.project_id == project_id)
    if asset_id:
        base = base.where(Finding.asset_id == asset_id)
    if severity:
        base = base.where(Finding.severity == severity)
    if engine:
        base = base.where(Finding.engine == engine)
    findings = db.execute(base).scalars().all()

    created_trend: dict[str, int] = {}
    resolved_trend: dict[str, int] = {}
    for finding in findings:
        if finding.first_seen_at and finding.first_seen_at >= since:
            key = finding.first_seen_at.date().isoformat()
            created_trend[key] = created_trend.get(key, 0) + 1
        if finding.resolved_at and finding.resolved_at >= since:
            key = finding.resolved_at.date().isoformat()
            resolved_trend[key] = resolved_trend.get(key, 0) + 1

    by_severity = {s.value: 0 for s in Severity}
    by_status: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_status[finding.status] = by_status.get(finding.status, 0) + 1
        by_category[finding.category] = by_category.get(finding.category, 0) + 1

    mttr_samples = []
    mttr_by_severity: dict[str, list[float]] = {}
    for finding in findings:
        if finding.status in FIXED_STATES and finding.resolved_at and finding.first_seen_at:
            days_to_fix = (finding.resolved_at - finding.first_seen_at).total_seconds() / 86400
            if days_to_fix >= 0:
                mttr_samples.append(days_to_fix)
                mttr_by_severity.setdefault(finding.severity, []).append(days_to_fix)
    mean = lambda values: round(sum(values) / len(values), 2) if values else None  # noqa: E731

    projects = db.execute(
        select(Project).where(Project.organization_id == org_id, Project.deleted_at.is_(None))
    ).scalars().all()
    project_comparison = []
    for project in projects[:20]:
        project_findings = [f for f in findings if f.project_id == project.id]
        open_count = len([f for f in project_findings if f.status in {s.value for s in OPEN_STATES}])
        project_comparison.append(
            {
                "project_id": project.id,
                "project": project.name,
                "open": open_count,
                "critical": len([f for f in project_findings if f.severity == "critical" and f.status in {s.value for s in OPEN_STATES}]),
                "resolved": len([f for f in project_findings if f.status in {s.value for s in RESOLVED_STATES}]),
            }
        )

    jobs = db.execute(
        select(ScanJob.engine, ScanJob.state, func.count(ScanJob.id)).where(ScanJob.organization_id == org_id).group_by(ScanJob.engine, ScanJob.state)
    ).all()
    scanner_rates = []
    for eng in sorted({row[0] for row in jobs}):
        completed = sum(int(count) for e, state, count in jobs if e == eng and state == "completed")
        failed = sum(int(count) for e, state, count in jobs if e == eng and state == "failed")
        total = completed + failed
        scanner_rates.append({"engine": eng, "completed": completed, "failed": failed, "success_rate": round(completed / total, 3) if total else None})

    assessments_by_day = [
        {"date": str(day), "count": int(count)}
        for day, count in db.execute(
            select(func.date(Assessment.finished_at), func.count(Assessment.id))
            .where(Assessment.organization_id == org_id, Assessment.finished_at.is_not(None))
            .group_by(func.date(Assessment.finished_at)).order_by(func.date(Assessment.finished_at))
        ).all()
    ]

    return {
        "window_days": days,
        "filters": {"project_id": project_id, "asset_id": asset_id, "severity": severity, "engine": engine},
        "totals": {
            "findings": len(findings),
            "open": len([f for f in findings if f.status in {s.value for s in OPEN_STATES}]),
            "resolved": len([f for f in findings if f.status in {s.value for s in RESOLVED_STATES}]),
        },
        "created_trend": [{"date": k, "count": v} for k, v in sorted(created_trend.items())],
        "resolved_trend": [{"date": k, "count": v} for k, v in sorted(resolved_trend.items())],
        "severity_distribution": by_severity,
        "status_distribution": by_status,
        "category_distribution": [{"category": k, "count": v} for k, v in sorted(by_category.items(), key=lambda kv: -kv[1])],
        "mttr_days": {
            "overall": mean(mttr_samples),
            "by_severity": {k: mean(v) for k, v in mttr_by_severity.items()},
            "samples": len(mttr_samples),
            "definition": "mean days from first_seen_at to resolved_at for findings currently fixed/resolved",
        },
        "project_comparison": project_comparison,
        "scanner_success": scanner_rates,
        "assessments_by_day": assessments_by_day,
        "data_quality": {
            "basis": "persisted records; no simulation",
            "estimated_metrics": [],
            "notes": [
                "Trend charts include only records with timestamps inside the selected window.",
                "Mean time to remediate excludes findings resolved without a recorded resolution timestamp.",
                "Findings not re-observed in a later scan are not automatically marked resolved.",
            ],
        },
    }
