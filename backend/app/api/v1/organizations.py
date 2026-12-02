"""Organization, team and invitation management."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import Role
from app.core.db import get_db
from app.core.deps import OrgContext, get_current_user, get_org_context, require
from app.core.errors import bad_request, conflict, forbidden, not_found
from app.core.ratelimit import check_rate_limit
from app.core.rbac import ROLE_LABELS, assignable_roles, can_manage_member, permissions_for
from app.core.security import hash_token
from app.models import (
    Invitation,
    Organization,
    OrganizationMember,
    Plan,
    Project,
    ProjectMember,
    Subscription,
    User,
)
from app.schemas import (
    InvitationAcceptIn,
    InvitationOut,
    InviteIn,
    MemberOut,
    MemberRoleIn,
    OrganizationCreate,
    OrganizationOut,
    OrganizationUpdate,
    PlanOut,
)
from app.services import auth as auth_service
from app.services.audit import record_audit
from app.services.email import send_email

router = APIRouter(tags=["organizations"])


def _org_out(db: Session, org: Organization, role: str) -> OrganizationOut:
    count = db.execute(
        select(func.count(OrganizationMember.id)).where(OrganizationMember.organization_id == org.id)
    ).scalar_one()
    return OrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        plan_code=org.plan_code,
        role=role,
        member_count=int(count),
        created_at=org.created_at,
    )


@router.get("/organizations", response_model=list[OrganizationOut])
def list_organizations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.execute(
        select(OrganizationMember, Organization)
        .join(Organization, Organization.id == OrganizationMember.organization_id)
        .where(OrganizationMember.user_id == user.id, Organization.deleted_at.is_(None))
        .order_by(OrganizationMember.created_at)
    ).all()
    return [_org_out(db, org, member.role) for member, org in rows]


@router.post("/organizations", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
async def create_organization(
    payload: OrganizationCreate,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    await check_rate_limit("org-create", user.id, 5, 86400)
    if payload.slug and db.execute(select(Organization.id).where(Organization.slug == payload.slug)).first():
        raise conflict("That workspace slug is already taken", code="slug_taken")
    org = auth_service.create_organization(db, user, payload.name)
    if payload.slug:
        org.slug = payload.slug
    record_audit(
        db,
        action="organization.created",
        entity_type="organization",
        entity_id=org.id,
        organization_id=org.id,
        actor=user,
        request=request,
    )
    db.commit()
    return _org_out(db, org, Role.OWNER)


@router.get("/organizations/current")
def current_organization(ctx: OrgContext = Depends(get_org_context)):
    db, org = ctx.db, ctx.organization
    subscription = db.execute(select(Subscription).where(Subscription.organization_id == org.id)).scalar_one_or_none()
    plan = db.get(Plan, org.plan_code)
    return {
        "organization": _org_out(db, org, ctx.role),
        "role": ctx.role,
        "role_label": ROLE_LABELS.get(Role(ctx.role), ctx.role),
        "permissions": sorted(permissions_for(ctx.role)),
        "subscription": None
        if subscription is None
        else {
            "plan_code": subscription.plan_code,
            "status": subscription.status,
            "current_period_end": subscription.current_period_end,
            "cancel_at_period_end": subscription.cancel_at_period_end,
        },
        "plan": None if plan is None else PlanOut.model_validate(plan).model_dump(),
    }


@router.patch("/organizations/current", response_model=OrganizationOut)
def update_organization(
    payload: OrganizationUpdate,
    request: Request,
    ctx: OrgContext = Depends(require("org:update")),
):
    if payload.name is not None:
        ctx.organization.name = payload.name
    if payload.data_retention_days is not None:
        ctx.organization.data_retention_days = payload.data_retention_days
    record_audit(
        ctx.db,
        action="organization.updated",
        entity_type="organization",
        entity_id=ctx.org_id,
        organization_id=ctx.org_id,
        actor=ctx.user,
        request=request,
        metadata=payload.model_dump(exclude_unset=True),
    )
    ctx.db.commit()
    return _org_out(ctx.db, ctx.organization, ctx.role)


@router.get("/organizations/current/members", response_model=list[MemberOut])
def list_members(ctx: OrgContext = Depends(require("members:read"))):
    rows = ctx.db.execute(
        select(OrganizationMember, User)
        .join(User, User.id == OrganizationMember.user_id)
        .where(OrganizationMember.organization_id == ctx.org_id)
        .order_by(OrganizationMember.created_at)
    ).all()
    return [
        MemberOut(id=m.id, user_id=u.id, email=u.email, full_name=u.full_name, role=m.role, created_at=m.created_at)
        for m, u in rows
    ]


@router.post("/organizations/current/invitations", response_model=InvitationOut, status_code=status.HTTP_201_CREATED)
async def invite_member(
    payload: InviteIn,
    request: Request,
    ctx: OrgContext = Depends(require("members:manage")),
):
    await check_rate_limit("invite", ctx.org_id, 30, 3600)
    if payload.role not in assignable_roles(ctx.role):
        raise forbidden("You cannot grant that role")
    existing = ctx.db.execute(
        select(OrganizationMember)
        .join(User, User.id == OrganizationMember.user_id)
        .where(OrganizationMember.organization_id == ctx.org_id, User.email == payload.email.lower())
    ).scalar_one_or_none()
    if existing is not None:
        raise conflict("This person is already a member", code="already_member")
    plan = ctx.db.get(Plan, ctx.organization.plan_code)
    members = ctx.db.execute(
        select(func.count(OrganizationMember.id)).where(OrganizationMember.organization_id == ctx.org_id)
    ).scalar_one()
    pending = ctx.db.execute(
        select(func.count(Invitation.id)).where(
            Invitation.organization_id == ctx.org_id,
            Invitation.accepted_at.is_(None),
            Invitation.expires_at > datetime.now(timezone.utc),
        )
    ).scalar_one()
    if plan and int(members) + int(pending) >= plan.seat_limit:
        raise conflict(
            f"Your {plan.name} plan allows {plan.seat_limit} seats. Upgrade to invite more teammates.",
            code="seat_limit_reached",
        )
    if payload.project_id:
        project = ctx.db.get(Project, payload.project_id)
        if project is None or project.organization_id != ctx.org_id:
            raise not_found("Project")

    raw = secrets.token_urlsafe(32)
    invitation = Invitation(
        organization_id=ctx.org_id,
        email=payload.email.lower(),
        role=payload.role,
        project_id=payload.project_id,
        token_hash=hash_token(raw),
        invited_by=ctx.user.id,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    ctx.db.add(invitation)
    record_audit(
        ctx.db,
        action="organization.member_invited",
        entity_type="invitation",
        entity_id=invitation.id,
        organization_id=ctx.org_id,
        actor=ctx.user,
        request=request,
        metadata={"email": payload.email.lower(), "role": payload.role},
    )
    accept_url = f"{settings.frontend_url}/accept-invite?token={raw}"
    send_email(
        payload.email.lower(),
        f"You have been invited to {ctx.organization.name} on VulnX",
        f"{ctx.user.full_name} invited you as {ROLE_LABELS.get(Role(payload.role), payload.role)}.\n\n"
        f"Accept the invitation: {accept_url}\n\nThis link expires in 7 days.",
    )
    ctx.db.commit()
    return InvitationOut(
        id=invitation.id,
        email=invitation.email,
        role=invitation.role,
        expires_at=invitation.expires_at,
        accept_url=accept_url if settings.environment != "production" else None,
    )


@router.get("/organizations/current/invitations", response_model=list[InvitationOut])
def list_invitations(ctx: OrgContext = Depends(require("members:manage"))):
    rows = (
        ctx.db.execute(
            select(Invitation)
            .where(Invitation.organization_id == ctx.org_id, Invitation.accepted_at.is_(None))
            .order_by(Invitation.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [InvitationOut(id=i.id, email=i.email, role=i.role, expires_at=i.expires_at) for i in rows]


@router.patch("/organizations/current/members/{member_id}", response_model=MemberOut)
def update_member_role(
    member_id: str,
    payload: MemberRoleIn,
    request: Request,
    ctx: OrgContext = Depends(require("members:manage")),
):
    member = ctx.db.get(OrganizationMember, member_id)
    if member is None or member.organization_id != ctx.org_id:
        raise not_found("Member")
    if not can_manage_member(ctx.role, member.role) or payload.role not in assignable_roles(ctx.role):
        raise forbidden("You cannot change this member's role")
    if member.role == Role.OWNER and payload.role != Role.OWNER:
        owners = ctx.db.execute(
            select(func.count(OrganizationMember.id)).where(
                OrganizationMember.organization_id == ctx.org_id, OrganizationMember.role == Role.OWNER
            )
        ).scalar_one()
        if int(owners) <= 1:
            raise bad_request("An organization must keep at least one owner", code="last_owner")
    member.role = payload.role
    record_audit(
        ctx.db,
        action="organization.member_role_changed",
        entity_type="organization_member",
        entity_id=member.id,
        organization_id=ctx.org_id,
        actor=ctx.user,
        request=request,
        metadata={"role": payload.role},
    )
    ctx.db.commit()
    user = ctx.db.get(User, member.user_id)
    return MemberOut(
        id=member.id,
        user_id=member.user_id,
        email=user.email,
        full_name=user.full_name,
        role=member.role,
        created_at=member.created_at,
    )


@router.delete("/organizations/current/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    member_id: str,
    request: Request,
    ctx: OrgContext = Depends(require("members:manage")),
):
    member = ctx.db.get(OrganizationMember, member_id)
    if member is None or member.organization_id != ctx.org_id:
        raise not_found("Member")
    if not can_manage_member(ctx.role, member.role):
        raise forbidden("You cannot remove this member")
    if member.user_id == ctx.user.id:
        raise bad_request("You cannot remove yourself from the active organization", code="self_removal")
    if member.role == Role.OWNER:
        owners = ctx.db.execute(
            select(func.count(OrganizationMember.id)).where(
                OrganizationMember.organization_id == ctx.org_id, OrganizationMember.role == Role.OWNER
            )
        ).scalar_one()
        if int(owners) <= 1:
            raise bad_request("An organization must keep at least one owner", code="last_owner")
    ctx.db.delete(member)
    ctx.db.query(ProjectMember).filter(ProjectMember.user_id == member.user_id).delete(synchronize_session=False)
    record_audit(
        ctx.db,
        action="organization.member_removed",
        entity_type="organization_member",
        entity_id=member.id,
        organization_id=ctx.org_id,
        actor=ctx.user,
        request=request,
    )
    ctx.db.commit()


@router.post("/invitations/accept", response_model=OrganizationOut)
async def accept_invitation(
    payload: InvitationAcceptIn,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    invitation = db.execute(
        select(Invitation).where(Invitation.token_hash == hash_token(payload.token))
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    expires = invitation.expires_at if invitation else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if invitation is None or invitation.accepted_at is not None or (expires and expires < now):
        raise bad_request("This invitation is invalid or has expired", code="invalid_invitation")
    if invitation.email.lower() != user.email.lower():
        raise forbidden("This invitation was sent to a different email address")
    org = db.get(Organization, invitation.organization_id)
    if org is None or org.deleted_at is not None:
        raise bad_request("This organization is no longer available", code="invalid_invitation")
    existing = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == org.id, OrganizationMember.user_id == user.id
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            OrganizationMember(
                organization_id=org.id, user_id=user.id, role=invitation.role, invited_by=invitation.invited_by
            )
        )
    if invitation.project_id:
        project = db.get(Project, invitation.project_id)
        if project and project.organization_id == org.id:
            already = db.execute(
                select(ProjectMember).where(ProjectMember.project_id == project.id, ProjectMember.user_id == user.id)
            ).scalar_one_or_none()
            if already is None:
                db.add(ProjectMember(project_id=project.id, user_id=user.id, role="developer"))
    invitation.accepted_at = now
    if not user.default_organization_id:
        user.default_organization_id = org.id
    record_audit(
        db,
        action="organization.invitation_accepted",
        entity_type="invitation",
        entity_id=invitation.id,
        organization_id=org.id,
        actor=user,
        request=request,
    )
    db.commit()
    return _org_out(db, org, invitation.role)
