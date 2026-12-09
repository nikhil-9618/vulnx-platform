"""GitHub OAuth and repository scanning endpoints."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.core.db import get_db, utcnow
from app.core.deps import OrgContext, require
from app.core.errors import ApiError, not_found
from app.models import GitHubConnection, Repository
from app.schemas import RepositoryScanIn
from app.services.audit import record_audit
from app.services.github import oauth, repositories as repo_service
from app.services.integrations import manager

router = APIRouter(prefix="/github", tags=["github"])


def _connections(db, org_id: str) -> list[GitHubConnection]:  # noqa: ANN001
    return list(
        db.execute(
            select(GitHubConnection)
            .where(GitHubConnection.organization_id == org_id, GitHubConnection.revoked_at.is_(None))
            .order_by(GitHubConnection.connected_at.desc())
        ).scalars().all()
    )


@router.get("/connect")
def connect(ctx: OrgContext = Depends(require("integrations:manage"))):
    return {"authorize_url": oauth.authorize_url(ctx.org_id, ctx.user.id), "redirect_uri": oauth.redirect_uri()}


@router.get("/callback")
def callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    db=Depends(get_db),
):
    """OAuth callback. GitHub redirects the browser here without an API token, so
    the signed state is the credential: it names the organization and the user that
    started the flow, and it expires in ten minutes.
    """
    from app.core.config import settings
    from app.core.security import TokenError
    from app.models import OrganizationMember, User

    frontend = settings.frontend_url.rstrip("/")
    if error:
        return RedirectResponse(url=f"{frontend}/settings/integrations?github=denied", status_code=status.HTTP_303_SEE_OTHER)
    if not code or not state:
        raise ApiError(400, "oauth_incomplete", "GitHub did not return an authorization code.")
    payload = oauth.verify_state(state)
    org_id = str(payload.get("org") or "")
    user_id = str(payload.get("sub") or "")
    user = db.get(User, user_id)
    membership = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user_id, OrganizationMember.organization_id == org_id
        )
    ).scalar_one_or_none()
    if user is None or membership is None:
        raise ApiError(403, "oauth_state_mismatch", "This GitHub authorization no longer matches an organization member.")
    token = oauth.exchange_code(code)
    profile = oauth.fetch_user(token["access_token"])
    connection = oauth.store_connection(
        db, org_id=org_id, user_id=user_id, token=token["access_token"], scope=token["scope"], profile=profile
    )
    try:
        repo_service.sync_repositories(db, org_id=org_id, connection_id=connection.id, token=token["access_token"])
    except ApiError:
        # A token without repository scope can still be stored; the page shows why.
        pass
    record_audit(db, action="integration.github_connected", entity_type="github_connection", entity_id=connection.id,
                 organization_id=org_id, actor=user, request=None, metadata={"login": connection.login})
    db.commit()
    return RedirectResponse(url=f"{frontend}/settings/integrations?github=connected", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/connections")
def list_connections(ctx: OrgContext = Depends(require("integrations:read"))):
    return [
        {
            "id": row.id,
            "login": row.login,
            "avatar_url": row.avatar_url,
            "scopes": row.scopes,
            "connected_at": row.connected_at,
            "last_synced_at": row.last_synced_at,
        }
        for row in _connections(ctx.db, ctx.org_id)
    ]


@router.delete("/connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
def disconnect(connection_id: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    repo_service.disconnect(ctx.db, org_id=ctx.org_id, connection_id=connection_id)
    record_audit(ctx.db, action="integration.github_disconnected", entity_type="github_connection",
                 entity_id=connection_id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.get("/repositories")
def list_repositories(sync: bool = False, ctx: OrgContext = Depends(require("integrations:read"))):
    token, login = manager.github_token(ctx.db, ctx.org_id)
    if sync:
        if not token:
            raise ApiError(409, "github_not_connected", "Connect GitHub before syncing repositories.")
        connection = _connections(ctx.db, ctx.org_id)[0]
        repo_service.sync_repositories(ctx.db, org_id=ctx.org_id, connection_id=connection.id, token=token)
        connection.last_synced_at = utcnow()
        ctx.db.commit()
    rows = ctx.db.execute(
        select(Repository).where(Repository.organization_id == ctx.org_id).order_by(Repository.full_name)
    ).scalars().all()
    return {
        "connected": bool(token),
        "login": login,
        "repositories": [
            {
                "id": row.id,
                "full_name": row.full_name,
                "private": row.private,
                "default_branch": row.default_branch,
                "html_url": row.html_url,
                "language": row.language,
                "asset_id": row.asset_id,
                "authorized_at": row.authorized_at,
                "last_scanned_at": row.last_scanned_at,
            }
            for row in rows
        ],
    }


@router.post("/repositories/{repository_id}/scan", status_code=status.HTTP_201_CREATED)
def scan_repository(
    repository_id: str,
    payload: RepositoryScanIn,
    request: Request,
    ctx: OrgContext = Depends(require("assessments:create")),
):
    assessment = repo_service.scan_repository(
        ctx.db,
        org_id=ctx.org_id,
        repository_id=repository_id,
        user=ctx.user,
        confirm=payload.confirm,
        attestation=payload.attestation or "",
    )
    record_audit(ctx.db, action="github.repository_scanned", entity_type="assessment", entity_id=assessment.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"repository_id": repository_id, "engines": assessment.engines})
    return {"assessment_id": assessment.id, "state": assessment.state, "engines": assessment.engines}


@router.get("/repositories/{repository_id}/history")
def repository_history(repository_id: str, ctx: OrgContext = Depends(require("assessments:read"))):
    from app.models import Assessment

    repository = ctx.db.get(Repository, repository_id)
    if repository is None or repository.organization_id != ctx.org_id:
        raise not_found("Repository")
    if not repository.asset_id:
        return {"repository_id": repository_id, "scans": []}
    rows = ctx.db.execute(
        select(Assessment)
        .where(Assessment.organization_id == ctx.org_id, Assessment.asset_id == repository.asset_id)
        .order_by(Assessment.created_at.desc())
        .limit(20)
    ).scalars().all()
    return {
        "repository_id": repository_id,
        "scans": [
            {
                "id": row.id,
                "name": row.name,
                "state": row.state,
                "engines": row.engines,
                "created_at": row.created_at,
                "finished_at": row.finished_at,
                "findings": (row.summary or {}).get("findings_total"),
            }
            for row in rows
        ],
    }
