"""User directory endpoints (organization scoped)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select

from app.core.deps import OrgContext, require
from app.models import OrganizationMember, User

router = APIRouter(prefix="/users", tags=["users"])


@router.get("")
def list_users(
    q: str | None = Query(default=None, max_length=120),
    ctx: OrgContext = Depends(require("members:read")),
):
    stmt = (
        select(User, OrganizationMember.role)
        .join(OrganizationMember, OrganizationMember.user_id == User.id)
        .where(OrganizationMember.organization_id == ctx.org_id, User.deleted_at.is_(None))
        .order_by(User.full_name)
        .limit(100)
    )
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(User.email.ilike(like), User.full_name.ilike(like)))
    rows = ctx.db.execute(stmt).all()
    return [
        {"id": u.id, "email": u.email, "full_name": u.full_name, "role": role, "job_title": u.job_title}
        for u, role in rows
    ]
