"""Plan quota enforcement (scans per calendar month)."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.models import Organization, Plan, UsageRecord


def period_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def usage_this_month(db: Session, org_id: str) -> int:
    total = db.execute(
        select(func.coalesce(func.sum(UsageRecord.quantity), 0)).where(
            UsageRecord.organization_id == org_id,
            UsageRecord.period == period_now(),
            UsageRecord.kind == "assessment",
        )
    ).scalar_one()
    return int(total)


def check_scan_quota(db: Session, org: Organization) -> None:
    plan = db.get(Plan, org.plan_code)
    if plan is None:
        return
    used = usage_this_month(db, org.id)
    if used >= plan.scan_quota_monthly:
        raise ApiError(
            402,
            "scan_quota_exceeded",
            f"Your {plan.name} plan includes {plan.scan_quota_monthly} assessments per month. Upgrade to continue.",
            details={"used": used, "quota": plan.scan_quota_monthly, "plan": plan.code},
        )


def record_assessment_usage(db: Session, org_id: str, assessment_id: str) -> None:
    existing = db.execute(
        select(UsageRecord.id).where(
            UsageRecord.assessment_id == assessment_id, UsageRecord.kind == "assessment"
        )
    ).first()
    if existing is None:
        db.add(
            UsageRecord(
                organization_id=org_id,
                kind="assessment",
                quantity=1,
                period=period_now(),
                assessment_id=assessment_id,
            )
        )
