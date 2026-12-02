"""Organization audit trail (append-only, read API)."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select

from app.core.deps import OrgContext, require
from app.models import AuditLog, User
from app.schemas import Page

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
    action: str | None = None,
    entity_type: str | None = None,
    actor_id: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    q: str | None = Query(default=None, max_length=200),
    ctx: OrgContext = Depends(require("audit:read")),
):
    stmt = select(AuditLog, User).outerjoin(User, User.id == AuditLog.actor_id).where(
        AuditLog.organization_id == ctx.org_id
    )
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if entity_type:
        stmt = stmt.where(AuditLog.entity_type == entity_type)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if date_from:
        stmt = stmt.where(AuditLog.created_at >= date_from)
    if date_to:
        stmt = stmt.where(AuditLog.created_at <= date_to)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(AuditLog.action.ilike(like), AuditLog.entity_id.ilike(like), AuditLog.actor_email.ilike(like)))
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = ctx.db.execute(stmt.order_by(AuditLog.created_at.desc()).offset((page - 1) * size).limit(size)).all()
    return Page(
        items=[
            {
                "id": log.id,
                "action": log.action,
                "entity_type": log.entity_type,
                "entity_id": log.entity_id,
                "actor_id": log.actor_id,
                "actor": user.full_name if user else (log.actor_email or "System"),
                "metadata": log.metadata_json,
                "ip_address": log.ip_address,
                "request_id": log.request_id,
                "created_at": log.created_at,
            }
            for log, user in rows
        ],
        total=int(total), page=page, size=size,
    )
