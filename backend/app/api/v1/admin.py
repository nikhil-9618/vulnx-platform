"""Platform administration. Every operation requires a platform admin and is audited."""
from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, or_, select

from app.core.config import settings
from app.core.crypto import decrypt_json, encrypt_json, redact_secret
from app.core.db import get_db
from app.core.deps import get_platform_admin
from app.core.errors import bad_request, not_found
from app.models import (
    Assessment,
    AuditLog,
    FeatureFlag,
    Organization,
    PlatformSetting,
    ScanJob,
    User,
)
from app.schemas import (
    AdminOverviewOut,
    AiConfigIn,
    AiConfigOut,
    FeatureFlagIn,
    FeatureFlagOut,
)
from app.services.ai import provider as ai_provider
from app.services.audit import record_audit
from app.services.scanners.registry import scanner_health

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(get_platform_admin)])


def _storage_bytes() -> int:
    total = 0
    for root, _dirs, files in os.walk(settings.storage_path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


@router.get("/overview", response_model=AdminOverviewOut)
def overview(db=Depends(get_db)):
    users = db.execute(select(func.count(User.id)).where(User.deleted_at.is_(None))).scalar_one()
    orgs = db.execute(select(func.count(Organization.id)).where(Organization.deleted_at.is_(None))).scalar_one()
    by_state = {
        state: int(count)
        for state, count in db.execute(select(Assessment.state, func.count(Assessment.id)).group_by(Assessment.state)).all()
    }
    queue_depth = db.execute(
        select(func.count(ScanJob.id)).where(ScanJob.state.in_(["pending", "running"]))
    ).scalar_one()
    running = db.execute(select(func.count(Assessment.id)).where(Assessment.state == "running")).scalar_one()
    return AdminOverviewOut(
        users=int(users),
        organizations=int(orgs),
        assessments_by_state=by_state,
        queue_depth=int(queue_depth),
        workers_active=int(running),
        scanner_health=scanner_health(),
        storage_bytes=_storage_bytes(),
    )


@router.get("/users")
def list_users(
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=25, ge=1, le=100),
    db=Depends(get_db),
):
    stmt = select(User).where(User.deleted_at.is_(None))
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.email.ilike(like), User.full_name.ilike(like)))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(User.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    return {
        "items": [
            {
                "id": u.id, "email": u.email, "full_name": u.full_name, "is_active": u.is_active,
                "is_platform_admin": u.is_platform_admin, "email_verified": u.is_email_verified,
                "mfa_enabled": u.mfa_enabled, "created_at": u.created_at,
            }
            for u in rows
        ],
        "total": int(total), "page": page, "size": size,
    }


@router.patch("/users/{user_id}")
def update_user(user_id: str, payload: dict, request: Request, admin: User = Depends(get_platform_admin), db=Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise not_found("User")
    if "is_active" in payload:
        if user.id == admin.id and not payload["is_active"]:
            raise bad_request("You cannot deactivate your own account", code="self_deactivation")
        user.is_active = bool(payload["is_active"])
    record_audit(db, action="admin.user_updated", entity_type="user", entity_id=user.id, actor=admin,
                 request=request, metadata={"changes": payload})
    db.commit()
    return {"id": user.id, "is_active": user.is_active}


@router.get("/organizations")
def list_organizations(db=Depends(get_db)):
    rows = db.execute(
        select(Organization).where(Organization.deleted_at.is_(None)).order_by(Organization.created_at.desc()).limit(200)
    ).scalars().all()
    return [
        {"id": o.id, "name": o.name, "slug": o.slug, "plan_code": o.plan_code, "created_at": o.created_at}
        for o in rows
    ]


@router.get("/assessments/failed")
def failed_assessments(db=Depends(get_db)):
    rows = db.execute(
        select(Assessment).where(Assessment.state == "failed").order_by(Assessment.finished_at.desc()).limit(50)
    ).scalars().all()
    return [
        {
            "id": a.id, "organization_id": a.organization_id, "name": a.name, "profile": a.profile,
            "engines": a.engines, "error_code": a.error_code, "error_message": a.error_message,
            "finished_at": a.finished_at, "attempt": a.attempt,
        }
        for a in rows
    ]


@router.get("/queues")
def queues(db=Depends(get_db)):
    job_rows = db.execute(select(ScanJob.engine, ScanJob.state, func.count(ScanJob.id)).group_by(ScanJob.engine, ScanJob.state)).all()
    recent = db.execute(
        select(ScanJob).where(ScanJob.state == "failed").order_by(ScanJob.finished_at.desc()).limit(20)
    ).scalars().all()
    return {
        "by_engine_state": [{"engine": engine, "state": state, "count": int(count)} for engine, state, count in job_rows],
        "recent_failures": [
            {"id": job.id, "assessment_id": job.assessment_id, "engine": job.engine, "error_code": job.error_code,
             "error_message": job.error_message, "finished_at": job.finished_at}
            for job in recent
        ],
        "queue_mode": settings.queue_mode,
    }


@router.get("/feature-flags", response_model=list[FeatureFlagOut])
def list_flags(db=Depends(get_db)):
    rows = db.execute(select(FeatureFlag).order_by(FeatureFlag.key)).scalars().all()
    return [FeatureFlagOut.model_validate(row) for row in rows]


@router.put("/feature-flags", response_model=FeatureFlagOut)
def upsert_flag(payload: FeatureFlagIn, request: Request, admin: User = Depends(get_platform_admin), db=Depends(get_db)):
    flag = db.get(FeatureFlag, payload.key)
    if flag is None:
        flag = FeatureFlag(key=payload.key)
        db.add(flag)
    flag.description = payload.description
    flag.enabled = payload.enabled
    flag.updated_by = admin.id
    record_audit(db, action="admin.feature_flag_updated", entity_type="feature_flag", entity_id=flag.key,
                 actor=admin, request=request, metadata={"enabled": payload.enabled})
    db.commit()
    db.refresh(flag)
    return FeatureFlagOut.model_validate(flag)


@router.get("/ai-config", response_model=AiConfigOut)
def get_ai_config(db=Depends(get_db)):
    config = ai_provider.effective_config(db)
    return AiConfigOut(
        provider=config.provider,
        base_url=config.base_url,
        model=config.model,
        api_key_set=bool(config.api_key),
        source=config.source,
    )


@router.put("/ai-config", response_model=AiConfigOut)
def set_ai_config(payload: AiConfigIn, request: Request, admin: User = Depends(get_platform_admin), db=Depends(get_db)):
    existing = db.get(PlatformSetting, "ai_config")
    stored = decrypt_json(existing.value_enc) if existing else {}
    if payload.provider != "disabled" and not (payload.api_key or stored.get("api_key")):
        raise bad_request("An API key is required to enable the AI provider", code="api_key_required")
    value = {
        "provider": payload.provider,
        "base_url": payload.base_url or stored.get("base_url") or settings.ai_base_url,
        "model": payload.model or stored.get("model") or settings.ai_model,
        "api_key": payload.api_key or stored.get("api_key", ""),
    }
    if existing is None:
        existing = PlatformSetting(key="ai_config", value_enc=encrypt_json(value))
        db.add(existing)
    else:
        existing.value_enc = encrypt_json(value)
    existing.updated_by = admin.id
    record_audit(db, action="admin.ai_config_updated", entity_type="platform_setting", entity_id="ai_config",
                 actor=admin, request=request,
                 metadata={"provider": value["provider"], "model": value["model"], "api_key": redact_secret(value["api_key"])})
    db.commit()
    return AiConfigOut(
        provider=value["provider"], base_url=value["base_url"], model=value["model"],
        api_key_set=bool(value["api_key"]), source="platform",
    )


@router.post("/ai-config/test")
def test_ai_config(db=Depends(get_db)):
    return ai_provider.test_config(ai_provider.effective_config(db))


@router.get("/audit")
def platform_audit(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
    action: str | None = None,
    db=Depends(get_db),
):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(AuditLog.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    return {
        "items": [
            {
                "id": a.id, "action": a.action, "actor_email": a.actor_email, "entity_type": a.entity_type,
                "entity_id": a.entity_id, "organization_id": a.organization_id, "metadata": a.metadata_json,
                "ip_address": a.ip_address, "created_at": a.created_at,
            }
            for a in rows
        ],
        "total": int(total), "page": page, "size": size,
    }


@router.post("/assessments/{assessment_id}/cancel")
def force_cancel(assessment_id: str, request: Request, admin: User = Depends(get_platform_admin), db=Depends(get_db)):
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise not_found("Assessment")
    from app.core.db import utcnow
    from app.services.assessment_runner import request_cancel

    assessment.state = "cancelled"
    assessment.cancelled_at = utcnow()
    assessment.finished_at = utcnow()
    assessment.error_code = "cancelled_by_admin"
    assessment.error_message = "Cancelled by a platform administrator."
    request_cancel(assessment.id)
    record_audit(db, action="admin.assessment_cancelled", entity_type="assessment", entity_id=assessment.id,
                 organization_id=assessment.organization_id, actor=admin, request=request)
    db.commit()
    return {"id": assessment.id, "state": assessment.state}
