"""Testing authorization endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select

from app.core.deps import OrgContext, require
from app.core.errors import not_found
from app.models import Asset, Authorization, User
from app.schemas import AuthorizationCreate, AuthorizationDecisionIn, AuthorizationOut, ScopeIn
from app.services import authorizations as authz_service
from app.services.notifications import notify

router = APIRouter(prefix="/authorizations", tags=["authorizations"])


def _out(db, authorization: Authorization, asset_name: str | None = None) -> AuthorizationOut:
    scopes = authz_service.scopes_of(db, authorization)
    return AuthorizationOut(
        id=authorization.id,
        asset_id=authorization.asset_id,
        asset_name=asset_name,
        status=authorization.status,
        profile=authorization.profile,
        attestation=authorization.attestation,
        requested_by=authorization.requested_by,
        approved_by=authorization.approved_by,
        expires_at=authorization.expires_at,
        created_at=authorization.created_at,
        scopes=[ScopeIn(kind=kind, value=value) for kind, values in scopes.items() for value in values],
        limits=authorization.limits,
    )


@router.get("", response_model=list[AuthorizationOut])
def list_authorizations(
    asset_id: str | None = Query(default=None),
    ctx: OrgContext = Depends(require("authorizations:read")),
):
    stmt = select(Authorization).where(Authorization.organization_id == ctx.org_id)
    if asset_id:
        stmt = stmt.where(Authorization.asset_id == asset_id)
    rows = ctx.db.execute(stmt.order_by(Authorization.created_at.desc()).limit(200)).scalars().all()
    names = dict(ctx.db.execute(select(Asset.id, Asset.name).where(Asset.organization_id == ctx.org_id)).all())
    return [_out(ctx.db, row, names.get(row.asset_id)) for row in rows]


@router.get("/{authorization_id}", response_model=AuthorizationOut)
def get_authorization(authorization_id: str, ctx: OrgContext = Depends(require("authorizations:read"))):
    row = ctx.db.get(Authorization, authorization_id)
    if row is None or row.organization_id != ctx.org_id:
        raise not_found("Authorization")
    asset = ctx.db.get(Asset, row.asset_id)
    return _out(ctx.db, row, asset.name if asset else None)


@router.post("", response_model=AuthorizationOut, status_code=status.HTTP_201_CREATED)
def create_authorization(
    payload: AuthorizationCreate,
    request: Request,
    ctx: OrgContext = Depends(require("assets:verify")),
):
    asset = ctx.db.get(Asset, payload.asset_id)
    if asset is None or asset.organization_id != ctx.org_id or asset.deleted_at is not None:
        raise not_found("Asset")
    authorization = authz_service.create_authorization(
        ctx.db,
        org_id=ctx.org_id,
        asset=asset,
        profile=payload.profile,
        attestation=payload.attestation,
        expires_in_days=payload.expires_in_days,
        scopes=[s.model_dump() for s in payload.scopes],
        limits=payload.limits,
        user=ctx.user,
        request=request,
    )
    notify(
        ctx.db,
        organization_id=ctx.org_id,
        user_ids=[ctx.user.id],
        event="authorization.requested",
        title="Authorization awaiting approval",
        body=f"A {payload.profile} testing authorization for {asset.name} needs a second approver.",
        link=f"/assets/{asset.id}",
        severity="info",
    )
    ctx.db.commit()
    return _out(ctx.db, authorization, asset.name)


@router.post("/{authorization_id}/decision", response_model=AuthorizationOut)
def decide_authorization(
    authorization_id: str,
    payload: AuthorizationDecisionIn,
    request: Request,
    ctx: OrgContext = Depends(require("authorizations:manage")),
):
    row = ctx.db.get(Authorization, authorization_id)
    if row is None or row.organization_id != ctx.org_id:
        raise not_found("Authorization")
    authz_service.approve_authorization(
        ctx.db, authorization=row, approver=ctx.user, approve=payload.approve, note=payload.note, request=request
    )
    asset = ctx.db.get(Asset, row.asset_id)
    notify(
        ctx.db,
        organization_id=ctx.org_id,
        user_ids=[row.requested_by],
        event="authorization.decided",
        title=f"Testing authorization {'approved' if payload.approve else 'revoked'}",
        body=f"{ctx.user.full_name} {'approved' if payload.approve else 'revoked'} the {row.profile} scope for {asset.name if asset else 'the asset'}.",
        link=f"/assets/{row.asset_id}",
        severity="info",
    )
    ctx.db.commit()
    return _out(ctx.db, row, asset.name if asset else None)
