"""Asset registration, verification and inventory."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile, status
from sqlalchemy import func, or_, select

from app.core.constants import OPEN_STATES, Severity
from app.core.db import utcnow
from app.core.deps import OrgContext, require, scoped_project
from app.core.errors import ApiError, conflict, not_found
from app.core.ratelimit import check_rate_limit
from app.models import Asset, AssetComponent, AssetVerification, Assessment, Finding, Project
from app.schemas import (
    AssetComponentOut,
    AssetCreate,
    AssetOut,
    AssetUpdate,
    AssetVerificationOut,
    ManualVerificationIn,
    Page,
    VerificationConfirmIn,
    VerificationStartOut,
)
from app.services import verification as verify_service
from app.services.access import scope_by_projects
from app.services.artifacts import delete_artifact, store_artifact
from app.services.assets import normalize_identifier
from app.services.audit import record_audit

router = APIRouter(prefix="/assets", tags=["assets"])


def _asset_out(db, asset: Asset, project_name: str | None = None) -> AssetOut:
    open_count = db.execute(
        select(func.count(Finding.id)).where(
            Finding.asset_id == asset.id, Finding.status.in_([s.value for s in OPEN_STATES])
        )
    ).scalar_one()
    critical = db.execute(
        select(func.count(Finding.id)).where(
            Finding.asset_id == asset.id,
            Finding.severity == Severity.CRITICAL,
            Finding.status.in_([s.value for s in OPEN_STATES]),
        )
    ).scalar_one()
    assessments = db.execute(select(func.count(Assessment.id)).where(Assessment.asset_id == asset.id)).scalar_one()
    return AssetOut(
        id=asset.id, name=asset.name, type=asset.type, identifier=asset.identifier,
        project_id=asset.project_id, project_name=project_name, environment=asset.environment,
        criticality=asset.criticality, verification_status=asset.verification_status,
        verified_at=asset.verified_at, data_classification=asset.data_classification, tags=asset.tags,
        metadata=asset.metadata_json, created_at=asset.created_at, open_findings=int(open_count),
        critical_findings=int(critical), assessment_count=int(assessments),
    )


def _get_asset(ctx: OrgContext, asset_id: str) -> Asset:
    asset = ctx.db.get(Asset, asset_id)
    if asset is None or asset.organization_id != ctx.org_id or asset.deleted_at is not None:
        raise not_found("Asset")
    return asset


@router.get("", response_model=Page[AssetOut])
def list_assets(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
    asset_type: str | None = Query(default=None, alias="type", max_length=24),
    project_id: str | None = None,
    environment: str | None = None,
    criticality: str | None = None,
    verification_status: str | None = None,
    q: str | None = Query(default=None, max_length=160),
    ctx: OrgContext = Depends(require("assets:read")),
):
    stmt = select(Asset).where(Asset.organization_id == ctx.org_id, Asset.deleted_at.is_(None))
    if asset_type:
        stmt = stmt.where(Asset.type == asset_type)
    if project_id:
        stmt = stmt.where(Asset.project_id == project_id)
    if environment:
        stmt = stmt.where(Asset.environment == environment)
    if criticality:
        stmt = stmt.where(Asset.criticality == criticality)
    if verification_status:
        stmt = stmt.where(Asset.verification_status == verification_status)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(Asset.name.ilike(like), Asset.identifier.ilike(like)))
    stmt = scope_by_projects(stmt, ctx, Asset.project_id)
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    assets = (
        ctx.db.execute(stmt.order_by(Asset.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    )
    project_names = dict(
        ctx.db.execute(select(Project.id, Project.name).where(Project.organization_id == ctx.org_id)).all()
    )
    return Page(items=[_asset_out(ctx.db, a, project_names.get(a.project_id)) for a in assets], total=int(total), page=page, size=size)


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(payload: AssetCreate, request: Request, ctx: OrgContext = Depends(require("assets:write"))):
    identifier = normalize_identifier(payload.type, payload.identifier)
    duplicate = ctx.db.execute(
        select(Asset.id).where(
            Asset.organization_id == ctx.org_id, Asset.type == payload.type,
            Asset.identifier == identifier, Asset.deleted_at.is_(None),
        )
    ).first()
    if duplicate:
        raise conflict("This asset is already registered", code="duplicate_asset")
    if payload.project_id:
        scoped_project(ctx.db, ctx.org_id, payload.project_id)
    asset = Asset(
        organization_id=ctx.org_id, project_id=payload.project_id, name=payload.name, type=payload.type,
        identifier=identifier, environment=payload.environment, criticality=payload.criticality,
        data_classification=payload.data_classification, tags=payload.tags, metadata_json=payload.metadata,
        created_by=ctx.user.id,
    )
    ctx.db.add(asset)
    record_audit(ctx.db, action="asset.created", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"type": asset.type, "identifier": identifier})
    ctx.db.commit()
    return _asset_out(ctx.db, asset)


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: str, ctx: OrgContext = Depends(require("assets:read"))):
    asset = _get_asset(ctx, asset_id)
    project_name = None
    if asset.project_id:
        project = ctx.db.get(Project, asset.project_id)
        project_name = project.name if project else None
    return _asset_out(ctx.db, asset, project_name)


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: str, payload: AssetUpdate, request: Request, ctx: OrgContext = Depends(require("assets:write"))):
    asset = _get_asset(ctx, asset_id)
    if payload.project_id is not None:
        scoped_project(ctx.db, ctx.org_id, payload.project_id)
        asset.project_id = payload.project_id
    for field in ("name", "environment", "criticality", "data_classification", "tags"):
        value = getattr(payload, field)
        if value is not None:
            setattr(asset, field, value)
    if payload.metadata is not None:
        asset.metadata_json = payload.metadata
    record_audit(ctx.db, action="asset.updated", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata=payload.model_dump(exclude_unset=True))
    ctx.db.commit()
    return _asset_out(ctx.db, asset)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: str, request: Request, ctx: OrgContext = Depends(require("assets:delete"))):
    asset = _get_asset(ctx, asset_id)
    running = ctx.db.execute(
        select(Assessment.id).where(Assessment.asset_id == asset.id, Assessment.state.in_(["running", "queued"]))
    ).first()
    if running:
        raise conflict("Cancel running assessments before deleting this asset", code="assessment_running")
    asset.deleted_at = utcnow()
    record_audit(ctx.db, action="asset.deleted", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.post("/{asset_id}/verify/start", response_model=VerificationStartOut)
async def start_verification(asset_id: str, request: Request, ctx: OrgContext = Depends(require("assets:verify"))):
    asset = _get_asset(ctx, asset_id)
    await check_rate_limit("asset-verify", asset.id, 10, 3600)
    if asset.verification_status == "verified":
        raise conflict("This asset is already verified", code="already_verified")
    method, token, instructions = verify_service.start_verification(ctx.db, asset)
    record_audit(ctx.db, action="asset.verification_started", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"method": method})
    ctx.db.commit()
    return VerificationStartOut(method=method, token=token, instructions=instructions)


@router.post("/{asset_id}/verify/confirm", response_model=AssetVerificationOut)
async def confirm_verification(
    asset_id: str,
    payload: VerificationConfirmIn,
    request: Request,
    ctx: OrgContext = Depends(require("assets:verify")),
):
    asset = _get_asset(ctx, asset_id)
    await check_rate_limit("asset-verify-confirm", asset.id, 15, 3600)
    record = verify_service.confirm_verification(ctx.db, asset, payload.method, ctx.user.id)
    record_audit(ctx.db, action="asset.verification_attempted", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"method": payload.method, "status": record.status})
    ctx.db.commit()
    return AssetVerificationOut(id=record.id, method=record.method, status=record.status,
                                evidence=record.evidence, created_at=record.created_at)


@router.post("/{asset_id}/verify/manual", response_model=AssetVerificationOut)
def manual_verification(
    asset_id: str,
    payload: ManualVerificationIn,
    request: Request,
    ctx: OrgContext = Depends(require("authorizations:manage")),
):
    asset = _get_asset(ctx, asset_id)
    record = verify_service.approve_manual(ctx.db, asset, ctx.user.id, payload.note)
    record_audit(ctx.db, action="asset.verification_manual_approved", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"note": note})
    ctx.db.commit()
    return AssetVerificationOut(id=record.id, method=record.method, status=record.status,
                                evidence=record.evidence, created_at=record.created_at)


@router.get("/{asset_id}/verifications", response_model=list[AssetVerificationOut])
def verification_history(asset_id: str, ctx: OrgContext = Depends(require("assets:read"))):
    _get_asset(ctx, asset_id)
    rows = ctx.db.execute(
        select(AssetVerification).where(AssetVerification.asset_id == asset_id)
        .order_by(AssetVerification.created_at.desc()).limit(50)
    ).scalars().all()
    return [AssetVerificationOut(id=r.id, method=r.method, status=r.status, evidence=r.evidence, created_at=r.created_at)
            for r in rows]


@router.post("/{asset_id}/artifact")
async def upload_artifact(
    asset_id: str,
    request: Request,
    file: UploadFile = File(...),
    ctx: OrgContext = Depends(require("assets:write")),
):
    asset = _get_asset(ctx, asset_id)
    await check_rate_limit("artifact-upload", asset.id, 10, 3600)
    if asset.metadata_json.get("local_path"):
        delete_artifact(asset.metadata_json)
    info = await store_artifact(asset.id, ctx.org_id, asset.type, file)
    asset.metadata_json = {**(asset.metadata_json or {}), **info, "uploaded_at": utcnow().isoformat()}
    record_audit(ctx.db, action="asset.artifact_uploaded", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"sha256": info["sha256"], "size_bytes": info["size_bytes"], "filename": info["filename"]})
    ctx.db.commit()
    return {k: info[k] for k in ("filename", "size_bytes", "sha256", "antivirus", "extracted_files", "storage_key")}


@router.delete("/{asset_id}/artifact", status_code=status.HTTP_204_NO_CONTENT)
def remove_artifact(asset_id: str, request: Request, ctx: OrgContext = Depends(require("assets:write"))):
    asset = _get_asset(ctx, asset_id)
    deleted = delete_artifact(asset.metadata_json or {})
    metadata = {k: v for k, v in (asset.metadata_json or {}).items() if k not in {"local_path", "stored_path", "storage_key", "sha256", "size_bytes", "antivirus", "extracted_files", "filename", "uploaded_at"}}
    asset.metadata_json = metadata
    record_audit(ctx.db, action="asset.artifact_deleted", entity_type="asset", entity_id=asset.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"deleted": deleted})
    ctx.db.commit()


@router.get("/{asset_id}/components", response_model=list[AssetComponentOut])
def asset_components(asset_id: str, ctx: OrgContext = Depends(require("assets:read"))):
    _get_asset(ctx, asset_id)
    rows = ctx.db.execute(
        select(AssetComponent).where(AssetComponent.asset_id == asset_id).order_by(AssetComponent.name).limit(500)
    ).scalars().all()
    return [AssetComponentOut.model_validate(r) for r in rows]
