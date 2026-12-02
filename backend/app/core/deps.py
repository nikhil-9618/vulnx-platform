"""Authentication and tenant-scoped authorization dependencies."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.errors import forbidden, not_found, unauthorized
from app.core.rbac import has_permission
from app.core.security import TokenError, decode_token
from app.models import Organization, OrganizationMember, User

bearer = HTTPBearer(auto_error=False)


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise unauthorized()
    try:
        payload = decode_token(credentials.credentials)
    except TokenError as exc:
        raise unauthorized(str(exc)) from exc
    user = db.get(User, payload["sub"])
    if user is None or user.deleted_at is not None or not user.is_active:
        raise unauthorized("Account is not active")
    return user


def _set_db_setting(db: Session, key: str, value: str) -> None:
    """Set a transaction-local PostgreSQL GUC used by RLS policies.

    SQLite has no row-level security and is only used for development/tests.
    The setting is scoped to the current transaction (set_config third argument
    is true), so pooled connections cannot leak tenant context.
    """
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT set_config(:key, :value, true)"), {"key": key, "value": value})


def get_platform_admin(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    if not user.is_platform_admin:
        raise forbidden("Platform administrator access required")
    _set_db_setting(db, "app.is_platform_admin", "true")
    return user


@dataclass
class OrgContext:
    db: Session
    user: User
    organization: Organization
    membership: OrganizationMember
    role: str

    @property
    def org_id(self) -> str:
        return self.organization.id


def get_org_context(
    x_organization_id: str | None = Header(default=None, alias="X-Organization-Id"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrgContext:
    """Resolve the active organization strictly from verified membership.

    A client-supplied organization id is never trusted on its own: it must match
    a membership row for the authenticated user.
    """
    org_id = x_organization_id or user.default_organization_id
    stmt = (
        select(OrganizationMember, Organization)
        .join(Organization, Organization.id == OrganizationMember.organization_id)
        .where(OrganizationMember.user_id == user.id, Organization.deleted_at.is_(None))
    )
    if org_id:
        stmt = stmt.where(OrganizationMember.organization_id == org_id)
    row = db.execute(stmt.order_by(OrganizationMember.created_at)).first()
    if row is None:
        if org_id:
            raise not_found("Organization")
        raise forbidden("You are not a member of any organization")
    membership, organization = row
    _set_db_setting(db, "app.organization_id", organization.id)
    _set_db_setting(db, "app.user_id", user.id)
    return OrgContext(db=db, user=user, organization=organization, membership=membership, role=membership.role)


def require(permission: str):
    def dependency(ctx: OrgContext = Depends(get_org_context)) -> OrgContext:
        if not has_permission(ctx.role, permission):
            raise forbidden()
        return ctx

    return dependency


def scoped_project(db: Session, org_id: str, project_id: str):  # noqa: ANN201
    from app.models import Project

    project = db.get(Project, project_id)
    if project is None or project.organization_id != org_id or project.deleted_at is not None:
        raise not_found("Project")
    return project
