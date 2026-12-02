"""Assessment lifecycle endpoints, live progress and schedules."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select

from app.core.config import settings
from app.core.constants import AssessmentState, ScanEngine, Severity
from app.core.db import SessionLocal, get_db, utcnow
from app.core.deps import OrgContext, require
from app.core.errors import ApiError, bad_request, conflict, forbidden, not_found
from app.core.security import TokenError, decode_token
from app.models import (
    Asset,
    Assessment,
    AssessmentSchedule,
    Finding,
    OrganizationMember,
    Plan,
    Project,
    ScanJob,
    UsageRecord,
    User,
)
from app.schemas import AssessmentCreate, AssessmentOut, Page, ScanJobOut, ScheduleIn, SseTicketOut
from app.services.access import can_view_project, visible_project_ids
from app.services.assessment_runner import assessment_progress_snapshot, request_cancel
from app.services.assets import default_engines, scan_engine_supported
from app.services.audit import record_audit
from app.services.authorizations import assert_scan_allowed, find_active_authorization
from app.services.notifications import notify_admins
from app.services.queue import enqueue_assessment
from app.services.scanners.registry import engine_catalog

router = APIRouter(prefix="/assessments", tags=["assessments"])

ACTIVE_STATES = {AssessmentState.QUEUED.value, AssessmentState.RUNNING.value, AssessmentState.PENDING.value}


def _get_assessment(ctx: OrgContext, assessment_id: str) -> Assessment:
    assessment = ctx.db.get(Assessment, assessment_id)
    if assessment is None or assessment.organization_id != ctx.org_id:
        raise not_found("Assessment")
    if not can_view_project(ctx.db, ctx, assessment.project_id):
        raise not_found("Assessment")
    return assessment


def _serialize(db, assessment: Assessment, names: dict, include_jobs: bool = True) -> AssessmentOut:
    counts = dict(
        db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.assessment_id == assessment.id)
            .group_by(Finding.severity)
        ).all()
    )
    jobs = []
    if include_jobs:
        jobs = [
            ScanJobOut.model_validate(job)
            for job in db.execute(
                select(ScanJob).where(ScanJob.assessment_id == assessment.id).order_by(ScanJob.created_at)
            ).scalars()
        ]
    return AssessmentOut(
        id=assessment.id,
        name=assessment.name,
        asset_id=assessment.asset_id,
        asset_name=names.get(assessment.asset_id),
        project_id=assessment.project_id,
        project_name=names.get(f"project:{assessment.project_id}"),
        profile=assessment.profile,
        engines=assessment.engines,
        state=assessment.state,
        progress=assessment.progress,
        attempt=assessment.attempt,
        error_code=assessment.error_code,
        error_message=assessment.error_message,
        created_at=assessment.created_at,
        started_at=assessment.started_at,
        finished_at=assessment.finished_at,
        queued_at=assessment.queued_at,
        summary=assessment.summary or {},
        finding_counts={severity.value: int(counts.get(severity.value, 0)) for severity in Severity},
        jobs=jobs,
    )


def _name_maps(db, org_id: str) -> dict:
    names = dict(db.execute(select(Asset.id, Asset.name).where(Asset.organization_id == org_id)).all())
    names.update({f"project:{pid}": name for pid, name in db.execute(select(Project.id, Project.name).where(Project.organization_id == org_id)).all()})
    return names


def _usage_this_month(db, org_id: str) -> int:
    period = datetime.now(timezone.utc).strftime("%Y-%m")
    total = db.execute(
        select(func.coalesce(func.sum(UsageRecord.quantity), 0)).where(
            UsageRecord.organization_id == org_id, UsageRecord.period == period, UsageRecord.kind == "assessment"
        )
    ).scalar_one()
    return int(total)


def _check_quota(db, ctx: OrgContext) -> None:
    plan = db.get(Plan, ctx.organization.plan_code)
    if plan is None:
        return
    used = _usage_this_month(db, ctx.org_id)
    if used >= plan.scan_quota_monthly:
        raise ApiError(
            402,
            "scan_quota_exceeded",
            f"Your {plan.name} plan includes {plan.scan_quota_monthly} assessments per month. Upgrade to continue.",
            details={"used": used, "quota": plan.scan_quota_monthly, "plan": plan.code},
        )


@router.get("/scanners")
def list_scanners(ctx: OrgContext = Depends(require("assessments:read"))):
    return engine_catalog()


@router.get("/schedules")
def list_schedules(ctx: OrgContext = Depends(require("assessments:read"))):
    rows = ctx.db.execute(
        select(AssessmentSchedule).where(AssessmentSchedule.organization_id == ctx.org_id)
        .order_by(AssessmentSchedule.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "asset_id": r.asset_id,
            "profile": r.profile,
            "engines": r.engines,
            "interval_hours": r.interval_hours,
            "enabled": r.enabled,
            "next_run_at": r.next_run_at,
        }
        for r in rows
    ]


@router.patch("/schedules/{schedule_id}")
def update_schedule(
    schedule_id: str,
    payload: dict,
    request: Request,
    ctx: OrgContext = Depends(require("assessments:create")),
):
    schedule = ctx.db.get(AssessmentSchedule, schedule_id)
    if schedule is None or schedule.organization_id != ctx.org_id:
        raise not_found("Schedule")
    if "enabled" in payload:
        schedule.enabled = bool(payload["enabled"])
        if schedule.enabled and schedule.next_run_at is None:
            schedule.next_run_at = utcnow() + timedelta(hours=schedule.interval_hours)
    if "interval_hours" in payload:
        try:
            interval = int(payload["interval_hours"])
        except (TypeError, ValueError) as exc:
            raise bad_request("interval_hours must be an integer") from exc
        if not 1 <= interval <= 8760:
            raise bad_request("interval_hours must be between 1 and 8760")
        schedule.interval_hours = interval
        schedule.next_run_at = utcnow() + timedelta(hours=interval)
    record_audit(ctx.db, action="assessment.schedule_updated", entity_type="assessment_schedule",
                 entity_id=schedule.id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return {"id": schedule.id, "enabled": schedule.enabled, "interval_hours": schedule.interval_hours, "next_run_at": schedule.next_run_at}


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: str, request: Request, ctx: OrgContext = Depends(require("assessments:create"))):
    schedule = ctx.db.get(AssessmentSchedule, schedule_id)
    if schedule is None or schedule.organization_id != ctx.org_id:
        raise not_found("Schedule")
    ctx.db.delete(schedule)
    record_audit(ctx.db, action="assessment.schedule_deleted", entity_type="assessment_schedule",
                 entity_id=schedule.id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.get("", response_model=Page[AssessmentOut])
def list_assessments(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
    state_filter: str | None = Query(default=None, alias="state"),
    asset_id: str | None = None,
    project_id: str | None = None,
    engine: str | None = None,
    q: str | None = Query(default=None, max_length=160),
    ctx: OrgContext = Depends(require("assessments:read")),
):
    stmt = select(Assessment).where(Assessment.organization_id == ctx.org_id)
    if state_filter:
        stmt = stmt.where(Assessment.state == state_filter)
    if asset_id:
        stmt = stmt.where(Assessment.asset_id == asset_id)
    if project_id:
        stmt = stmt.where(Assessment.project_id == project_id)
    if engine:
        stmt = stmt.where(Assessment.engines.contains(engine))
    if q:
        stmt = stmt.where(Assessment.name.ilike(f"%{q}%"))
    project_ids = visible_project_ids(ctx)
    if project_ids is not None:
        stmt = stmt.where(or_(Assessment.project_id.in_(project_ids), Assessment.project_id.is_(None)))
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = ctx.db.execute(stmt.order_by(Assessment.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    names = _name_maps(ctx.db, ctx.org_id)
    return Page(items=[_serialize(ctx.db, row, names) for row in rows], total=int(total), page=page, size=size)


@router.post("", response_model=AssessmentOut, status_code=status.HTTP_201_CREATED)
def create_assessment(
    payload: AssessmentCreate,
    request: Request,
    ctx: OrgContext = Depends(require("assessments:create")),
):
    asset = ctx.db.get(Asset, payload.asset_id)
    if asset is None or asset.organization_id != ctx.org_id or asset.deleted_at is not None:
        raise not_found("Asset")
    if asset.project_id and not can_view_project(ctx.db, ctx, asset.project_id):
        raise not_found("Asset")
    engines = list(dict.fromkeys(payload.engines)) or default_engines(asset.type, payload.profile)
    if not engines:
        raise bad_request("No compatible scan engine is available for this asset and profile", code="no_engines")
    for engine in engines:
        if not scan_engine_supported(asset.type, engine):
            raise bad_request(f"Engine {engine} cannot scan {asset.type} assets", code="engine_not_supported")
    _check_quota(ctx.db, ctx)

    name = payload.name or f"{asset.name} · {payload.profile.replace('_', ' ')}"
    assessment = Assessment(
        organization_id=ctx.org_id,
        project_id=payload.project_id or asset.project_id,
        asset_id=asset.id,
        name=name[:160],
        profile=payload.profile,
        engines=engines,
        created_by=ctx.user.id,
        state=AssessmentState.PENDING.value,
        queued_at=utcnow(),
    )
    ctx.db.add(assessment)
    ctx.db.flush()
    for engine in engines:
        ctx.db.add(ScanJob(assessment_id=assessment.id, organization_id=ctx.org_id, engine=engine))
    ctx.db.flush()

    blocked: str | None = None
    for engine in engines:
        try:
            assert_scan_allowed(ctx.db, assessment, engine)
        except ApiError as exc:
            blocked = exc.message
            assessment.error_code = exc.code
            break
    if blocked:
        assessment.state = AssessmentState.AUTHORIZATION_REQUIRED.value
        assessment.error_message = blocked
    else:
        assessment.state = AssessmentState.QUEUED.value
        active = find_active_authorization(ctx.db, asset.id)
        assessment.authorization_id = active.id if active else None
        ctx.db.add(
            UsageRecord(
                organization_id=ctx.org_id,
                kind="assessment",
                quantity=1,
                period=datetime.now(timezone.utc).strftime("%Y-%m"),
                assessment_id=assessment.id,
            )
        )

    if payload.schedule:
        schedule = AssessmentSchedule(
            organization_id=ctx.org_id,
            project_id=assessment.project_id,
            asset_id=asset.id,
            name=name[:160],
            profile=payload.profile,
            engines=engines,
            interval_hours=payload.schedule.interval_hours,
            enabled=True,
            next_run_at=utcnow() + timedelta(hours=payload.schedule.interval_hours),
            created_by=ctx.user.id,
        )
        ctx.db.add(schedule)
        ctx.db.flush()
        assessment.schedule_id = schedule.id

    record_audit(ctx.db, action="assessment.created", entity_type="assessment", entity_id=assessment.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"asset_id": asset.id, "engines": engines, "state": assessment.state})
    ctx.db.commit()
    if assessment.state == AssessmentState.QUEUED.value:
        enqueue_assessment(assessment.id)
    return _serialize(ctx.db, assessment, _name_maps(ctx.db, ctx.org_id))


@router.get("/{assessment_id}", response_model=AssessmentOut)
def get_assessment(assessment_id: str, ctx: OrgContext = Depends(require("assessments:read"))):
    assessment = _get_assessment(ctx, assessment_id)
    return _serialize(ctx.db, assessment, _name_maps(ctx.db, ctx.org_id))


@router.get("/{assessment_id}/progress")
def progress(assessment_id: str, ctx: OrgContext = Depends(require("assessments:read"))):
    assessment = _get_assessment(ctx, assessment_id)
    snapshot = assessment_progress_snapshot(assessment.id)
    if snapshot is None:
        raise not_found("Assessment")
    return snapshot


@router.delete("/{assessment_id}", status_code=status.HTTP_204_NO_CONTENT)
def cancel_assessment(assessment_id: str, request: Request, ctx: OrgContext = Depends(require("assessments:control"))):
    assessment = _get_assessment(ctx, assessment_id)
    if assessment.state in {s.value for s in (AssessmentState.COMPLETED, AssessmentState.FAILED, AssessmentState.CANCELLED)}:
        raise conflict("This assessment has already finished", code="already_finished")
    assessment.state = AssessmentState.CANCELLED.value
    assessment.cancelled_at = utcnow()
    assessment.finished_at = utcnow()
    assessment.error_code = "cancelled"
    assessment.error_message = "Cancelled by user."
    ctx.db.query(ScanJob).filter(ScanJob.assessment_id == assessment.id, ScanJob.state.in_(["pending", "running"])).update(
        {"state": "cancelled", "finished_at": utcnow()}, synchronize_session=False
    )
    request_cancel(assessment.id)
    record_audit(ctx.db, action="assessment.cancelled", entity_type="assessment", entity_id=assessment.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.post("/{assessment_id}/retry", response_model=AssessmentOut)
def retry_assessment(assessment_id: str, request: Request, ctx: OrgContext = Depends(require("assessments:control"))):
    assessment = _get_assessment(ctx, assessment_id)
    if assessment.state not in {AssessmentState.FAILED.value, AssessmentState.CANCELLED.value}:
        raise conflict("Only failed or cancelled assessments can be retried", code="not_retryable")
    _check_quota(ctx.db, ctx)
    assessment.attempt += 1
    assessment.state = AssessmentState.PENDING.value
    assessment.progress = 0
    assessment.error_code = None
    assessment.error_message = None
    assessment.started_at = None
    assessment.finished_at = None
    assessment.cancelled_at = None
    for job in ctx.db.execute(select(ScanJob).where(ScanJob.assessment_id == assessment.id)).scalars():
        job.state = "pending"
        job.progress = 0
        job.error_code = None
        job.error_message = None
        job.attempt += 1
        job.started_at = None
        job.finished_at = None
    ctx.db.flush()
    blocked = None
    for engine in assessment.engines:
        try:
            assert_scan_allowed(ctx.db, assessment, engine)
        except ApiError as exc:
            blocked = exc.message
            assessment.error_code = exc.code
            break
    if blocked:
        assessment.state = AssessmentState.AUTHORIZATION_REQUIRED.value
        assessment.error_message = blocked
    else:
        assessment.state = AssessmentState.QUEUED.value
        assessment.queued_at = utcnow()
        ctx.db.add(
            UsageRecord(
                organization_id=ctx.org_id, kind="assessment", quantity=1,
                period=datetime.now(timezone.utc).strftime("%Y-%m"), assessment_id=assessment.id,
            )
        )
    record_audit(ctx.db, action="assessment.retried", entity_type="assessment", entity_id=assessment.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"attempt": assessment.attempt})
    ctx.db.commit()
    if assessment.state == AssessmentState.QUEUED.value:
        enqueue_assessment(assessment.id)
    return _serialize(ctx.db, assessment, _name_maps(ctx.db, ctx.org_id))


@router.post("/{assessment_id}/start", response_model=AssessmentOut)
def start_assessment(assessment_id: str, request: Request, ctx: OrgContext = Depends(require("assessments:control"))):
    assessment = _get_assessment(ctx, assessment_id)
    if assessment.state != AssessmentState.AUTHORIZATION_REQUIRED.value:
        raise conflict("This assessment is not waiting for authorization", code="not_waiting")
    blocked = None
    for engine in assessment.engines:
        try:
            assert_scan_allowed(ctx.db, assessment, engine)
        except ApiError as exc:
            blocked = exc.message
            assessment.error_code = exc.code
            break
    if blocked:
        raise ApiError(409, "authorization_required", blocked)
    _check_quota(ctx.db, ctx)
    assessment.state = AssessmentState.QUEUED.value
    assessment.error_code = None
    assessment.error_message = None
    assessment.queued_at = utcnow()
    ctx.db.add(
        UsageRecord(
            organization_id=ctx.org_id, kind="assessment", quantity=1,
            period=datetime.now(timezone.utc).strftime("%Y-%m"), assessment_id=assessment.id,
        )
    )
    record_audit(ctx.db, action="assessment.started", entity_type="assessment", entity_id=assessment.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    enqueue_assessment(assessment.id)
    return _serialize(ctx.db, assessment, _name_maps(ctx.db, ctx.org_id))


@router.get("/{assessment_id}/stream")
async def stream_assessment(assessment_id: str, ticket: str, request: Request):
    try:
        claims = decode_token(ticket, expected_type="sse")
    except TokenError as exc:
        raise forbidden("Invalid stream ticket") from exc
    with SessionLocal() as db:
        assessment = db.get(Assessment, assessment_id)
        if assessment is None:
            raise not_found("Assessment")
        member = db.execute(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == assessment.organization_id,
                OrganizationMember.user_id == claims["sub"],
            )
        ).scalar_one_or_none()
        if member is None:
            raise not_found("Assessment")
        initial = assessment_progress_snapshot(assessment_id)

    async def events():
        yield f"event: snapshot\ndata: {json.dumps(initial)}\n\n"
        terminal = {s.value for s in (AssessmentState.COMPLETED, AssessmentState.FAILED, AssessmentState.CANCELLED)}
        started = asyncio.get_event_loop().time()
        last_payload = None
        while True:
            if await request.is_disconnected():
                return
            await asyncio.sleep(1.5)
            snapshot = await asyncio.to_thread(assessment_progress_snapshot, assessment_id)
            if snapshot is None:
                return
            if snapshot != last_payload:
                yield f"event: progress\ndata: {json.dumps(snapshot)}\n\n"
                last_payload = snapshot
            else:
                yield ": keep-alive\n\n"
            if snapshot["state"] in terminal:
                yield f"event: done\ndata: {json.dumps(snapshot)}\n\n"
                return
            if asyncio.get_event_loop().time() - started > 600:
                yield "event: timeout\ndata: {}\n\n"
                return

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
