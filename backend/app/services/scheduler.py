"""Recurring assessment schedules."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core.constants import AssessmentState
from app.core.db import SessionLocal, utcnow
from app.models import Assessment, AssessmentSchedule, Asset, ScanJob, UsageRecord
from app.services.authorizations import find_active_authorization
from app.services.queue import enqueue_assessment


def create_assessment_from_schedule(schedule_id: str) -> str | None:
    db = SessionLocal()
    try:
        schedule = db.get(AssessmentSchedule, schedule_id)
        if schedule is None or not schedule.enabled:
            return None
        asset = db.get(Asset, schedule.asset_id)
        if asset is None or asset.deleted_at is not None or asset.verification_status != "verified":
            schedule.next_run_at = utcnow() + timedelta(hours=schedule.interval_hours)
            db.commit()
            return None
        authorization = find_active_authorization(db, asset.id)
        state = AssessmentState.QUEUED.value if authorization else AssessmentState.AUTHORIZATION_REQUIRED.value
        assessment = Assessment(
            organization_id=schedule.organization_id,
            project_id=schedule.project_id,
            asset_id=schedule.asset_id,
            authorization_id=authorization.id if authorization else None,
            name=schedule.name,
            profile=schedule.profile,
            engines=schedule.engines,
            created_by=schedule.created_by,
            schedule_id=schedule.id,
            state=state,
            queued_at=utcnow(),
            error_code=None if authorization else "authorization_required",
            error_message=None if authorization else "Approve a testing authorization to run scheduled assessments.",
        )
        db.add(assessment)
        db.flush()
        for engine in schedule.engines:
            db.add(ScanJob(assessment_id=assessment.id, organization_id=schedule.organization_id, engine=engine))
        db.add(
            UsageRecord(
                organization_id=schedule.organization_id,
                kind="assessment",
                quantity=1,
                period=utcnow().strftime("%Y-%m"),
                assessment_id=assessment.id,
            )
        )
        schedule.next_run_at = utcnow() + timedelta(hours=schedule.interval_hours)
        db.commit()
        assessment_id = assessment.id
    finally:
        db.close()
    if state == AssessmentState.QUEUED.value:
        enqueue_assessment(assessment_id)
    return assessment_id


def dispatch_due_schedules() -> int:
    db = SessionLocal()
    try:
        due_ids = list(
            db.execute(
                select(AssessmentSchedule.id).where(
                    AssessmentSchedule.enabled.is_(True),
                    AssessmentSchedule.next_run_at.is_not(None),
                    AssessmentSchedule.next_run_at <= utcnow(),
                )
            ).scalars()
        )
    finally:
        db.close()
    dispatched = 0
    for schedule_id in due_ids:
        if create_assessment_from_schedule(schedule_id):
            dispatched += 1
    return dispatched
