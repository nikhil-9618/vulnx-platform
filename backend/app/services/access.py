"""Project-level visibility rules.

Owners, security admins, analysts and auditors see the whole organization.
Developers only see projects they are explicitly a member of (plus unscoped
assets, which belong to the organization rather than a project).
"""
from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.constants import Role
from app.core.deps import OrgContext
from app.models import ProjectMember


def visible_project_ids(ctx: OrgContext) -> list[str] | None:
    if ctx.role != Role.DEVELOPER:
        return None
    return list(
        ctx.db.execute(
            select(ProjectMember.project_id).where(ProjectMember.user_id == ctx.user.id)
        ).scalars()
    )


def scope_by_projects(stmt, ctx: OrgContext, project_column):  # noqa: ANN001
    ids = visible_project_ids(ctx)
    if ids is None:
        return stmt
    return stmt.where(or_(project_column.in_(ids), project_column.is_(None)))


def can_view_project(db: Session, ctx: OrgContext, project_id: str | None) -> bool:
    if project_id is None:
        return True
    ids = visible_project_ids(ctx)
    if ids is None:
        return True
    return project_id in ids
