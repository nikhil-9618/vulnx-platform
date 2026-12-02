"""Project management."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, select

from app.core.constants import OPEN_STATES, Severity
from app.core.db import utcnow
from app.core.deps import OrgContext, require, scoped_project
from app.core.errors import conflict, forbidden, not_found
from app.models import Asset, Assessment, Finding, Project, ProjectMember, User
from app.schemas import ProjectCreate, ProjectMemberIn, ProjectMemberOut, ProjectOut, ProjectUpdate
from app.services.access import scope_by_projects, visible_project_ids
from app.services.audit import record_audit

router = APIRouter(prefix="/projects", tags=["projects"])


def _serialize(db, project: Project) -> ProjectOut:
    assets = db.execute(select(func.count(Asset.id)).where(Asset.project_id == project.id, Asset.deleted_at.is_(None))).scalar_one()
    assessments = db.execute(select(func.count(Assessment.id)).where(Assessment.project_id == project.id)).scalar_one()
    open_findings = db.execute(
        select(func.count(Finding.id)).where(
            Finding.project_id == project.id, Finding.status.in_([s.value for s in OPEN_STATES])
        )
    ).scalar_one()
    critical = db.execute(
        select(func.count(Finding.id)).where(
            Finding.project_id == project.id,
            Finding.severity == Severity.CRITICAL,
            Finding.status.in_([s.value for s in OPEN_STATES]),
        )
    ).scalar_one()
    return ProjectOut(
        id=project.id, name=project.name, key=project.key, description=project.description,
        archived_at=project.archived_at, created_at=project.created_at, asset_count=int(assets),
        assessment_count=int(assessments), open_findings=int(open_findings), critical_findings=int(critical),
    )


@router.get("", response_model=list[ProjectOut])
def list_projects(
    include_archived: bool = Query(default=False),
    q: str | None = Query(default=None, max_length=120),
    ctx: OrgContext = Depends(require("projects:read")),
):
    stmt = select(Project).where(Project.organization_id == ctx.org_id, Project.deleted_at.is_(None))
    if not include_archived:
        stmt = stmt.where(Project.archived_at.is_(None))
    if q:
        stmt = stmt.where(Project.name.ilike(f"%{q}%"))
    stmt = scope_by_projects(stmt, ctx, Project.id)
    projects = ctx.db.execute(stmt.order_by(Project.created_at.desc())).scalars().all()
    return [_serialize(ctx.db, p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    request: Request,
    ctx: OrgContext = Depends(require("projects:write")),
):
    exists = ctx.db.execute(
        select(Project.id).where(
            Project.organization_id == ctx.org_id, Project.key == payload.key, Project.deleted_at.is_(None)
        )
    ).first()
    if exists:
        raise conflict("A project with that key already exists", code="key_taken")
    project = Project(
        organization_id=ctx.org_id, name=payload.name, key=payload.key,
        description=payload.description, created_by=ctx.user.id,
    )
    ctx.db.add(project)
    ctx.db.flush()
    ctx.db.add(ProjectMember(project_id=project.id, user_id=ctx.user.id, role=ctx.role))
    record_audit(ctx.db, action="project.created", entity_type="project", entity_id=project.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return _serialize(ctx.db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: str, ctx: OrgContext = Depends(require("projects:read"))):
    project = scoped_project(ctx.db, ctx.org_id, project_id)
    ids = visible_project_ids(ctx)
    if ids is not None and project.id not in ids:
        raise not_found("Project")
    return _serialize(ctx.db, project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: str,
    payload: ProjectUpdate,
    request: Request,
    ctx: OrgContext = Depends(require("projects:write")),
):
    project = scoped_project(ctx.db, ctx.org_id, project_id)
    if payload.name is not None:
        project.name = payload.name
    if payload.description is not None:
        project.description = payload.description
    if payload.archived is not None:
        project.archived_at = None if not payload.archived else utcnow()
    record_audit(ctx.db, action="project.updated", entity_type="project", entity_id=project.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata=payload.model_dump(exclude_unset=True))
    ctx.db.commit()
    return _serialize(ctx.db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    request: Request,
    ctx: OrgContext = Depends(require("projects:delete")),
):
    project = scoped_project(ctx.db, ctx.org_id, project_id)
    project.deleted_at = utcnow()
    record_audit(ctx.db, action="project.deleted", entity_type="project", entity_id=project.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.get("/{project_id}/members", response_model=list[ProjectMemberOut])
def list_project_members(project_id: str, ctx: OrgContext = Depends(require("projects:read"))):
    scoped_project(ctx.db, ctx.org_id, project_id)
    rows = ctx.db.execute(
        select(ProjectMember, User).join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == project_id)
    ).all()
    return [
        ProjectMemberOut(id=m.id, user_id=u.id, email=u.email, full_name=u.full_name, role=m.role)
        for m, u in rows
    ]


@router.post("/{project_id}/members", response_model=ProjectMemberOut, status_code=status.HTTP_201_CREATED)
def add_project_member(
    project_id: str,
    payload: ProjectMemberIn,
    request: Request,
    ctx: OrgContext = Depends(require("projects:write")),
):
    scoped_project(ctx.db, ctx.org_id, project_id)
    user = ctx.db.get(User, payload.user_id)
    if user is None:
        raise not_found("User")
    from app.models import OrganizationMember

    is_member = ctx.db.execute(
        select(OrganizationMember.id).where(
            OrganizationMember.organization_id == ctx.org_id, OrganizationMember.user_id == user.id
        )
    ).first()
    if not is_member:
        raise forbidden("User is not a member of this organization")
    existing = ctx.db.execute(
        select(ProjectMember).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user.id)
    ).scalar_one_or_none()
    if existing:
        existing.role = payload.role
        member = existing
    else:
        member = ProjectMember(project_id=project_id, user_id=user.id, role=payload.role)
        ctx.db.add(member)
    record_audit(ctx.db, action="project.member_added", entity_type="project_member", entity_id=member.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"user_id": user.id, "role": payload.role})
    ctx.db.commit()
    return ProjectMemberOut(id=member.id, user_id=user.id, email=user.email, full_name=user.full_name, role=member.role)


@router.delete("/{project_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_project_member(
    project_id: str,
    member_id: str,
    request: Request,
    ctx: OrgContext = Depends(require("projects:write")),
):
    scoped_project(ctx.db, ctx.org_id, project_id)
    member = ctx.db.get(ProjectMember, member_id)
    if member is None or member.project_id != project_id:
        raise not_found("Project member")
    ctx.db.delete(member)
    record_audit(ctx.db, action="project.member_removed", entity_type="project_member", entity_id=member.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
