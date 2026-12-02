"""Testing authorization: scope construction and enforcement."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.constants import AssessmentProfile, AssetType, AuthorizationStatus, VerificationStatus
from app.core.errors import ApiError, bad_request, forbidden, not_found
from app.models import Asset, Assessment, Authorization, AuthorizationScope, User
from app.services.assets import scan_engine_supported
from app.services.audit import record_audit
from app.services.net_guard import ScopeRules

DEFAULT_PORTS = [80, 443]
PASSIVE_ENGINES = ["http_passive", "openapi"]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    return None if value is None else (value if value.tzinfo else value.replace(tzinfo=timezone.utc))


def profile_defaults(profile: str, asset_type: str) -> dict:
    if profile == AssessmentProfile.PASSIVE:
        engines = [e for e in PASSIVE_ENGINES if scan_engine_supported(asset_type, e)]
        return {"paths": ["/"], "ports": DEFAULT_PORTS, "methods": ["GET", "HEAD", "OPTIONS"], "engines": engines}
    if profile == AssessmentProfile.BASELINE:
        engines = [e for e in ["http_passive", "zap", "openapi"] if scan_engine_supported(asset_type, e)]
        return {"paths": ["/"], "ports": DEFAULT_PORTS, "methods": ["GET", "HEAD", "OPTIONS"], "engines": engines}
    if profile == AssessmentProfile.AUTHORIZED_ACTIVE:
        return {"paths": [], "ports": DEFAULT_PORTS, "methods": ["GET", "POST", "HEAD", "OPTIONS"], "engines": [e for e in ["http_passive", "zap", "openapi"] if scan_engine_supported(asset_type, e)]}
    if profile == AssessmentProfile.API_SECURITY:
        return {"paths": ["/"], "ports": DEFAULT_PORTS, "methods": ["GET", "HEAD", "OPTIONS"], "engines": [e for e in ["http_passive", "openapi"] if scan_engine_supported(asset_type, e)]}
    if profile == AssessmentProfile.SAST:
        return {"paths": ["/"], "ports": [], "methods": [], "engines": ["semgrep"]}
    if profile == AssessmentProfile.SCA:
        return {"paths": ["/"], "ports": [], "methods": [], "engines": ["osv"] if asset_type == AssetType.REPOSITORY else ["trivy"]}
    if profile == AssessmentProfile.MOBILE_STATIC:
        return {"paths": ["/"], "ports": [], "methods": [], "engines": ["mobsf"]}
    if profile == AssessmentProfile.CONTAINER:
        return {"paths": ["/"], "ports": [], "methods": [], "engines": ["trivy"]}
    raise bad_request("Unknown assessment profile", code="invalid_profile")


def create_authorization(
    db: Session,
    *,
    org_id: str,
    asset: Asset,
    profile: str,
    attestation: str,
    expires_in_days: int,
    scopes: list[dict],
    limits: dict,
    user: User,
    request: Request | None = None,
) -> Authorization:
    if asset.verification_status != VerificationStatus.VERIFIED:
        raise ApiError(
            409,
            "asset_not_verified",
            "Verify ownership of this asset before requesting testing authorization.",
            details={"next_step": "POST /assets/{id}/verify/start"},
        )
    defaults = profile_defaults(profile, asset.type)
    if profile == AssessmentProfile.AUTHORIZED_ACTIVE and not any(s["kind"] == "path_prefix" for s in scopes):
        raise ApiError(
            422,
            "explicit_scope_required",
            "Active testing requires explicit path prefixes in the authorization scope.",
        )

    authorization = Authorization(
        asset_id=asset.id,
        organization_id=org_id,
        status=AuthorizationStatus.PENDING.value,
        profile=profile,
        attestation=attestation,
        requested_by=user.id,
        expires_at=_now() + timedelta(days=expires_in_days),
        limits={**{"max_requests": 500, "requests_per_second": 2, "max_duration_seconds": 600}, **limits},
    )
    db.add(authorization)
    db.flush()

    supplied: dict[str, set[str]] = {}
    for row in scopes:
        supplied.setdefault(row["kind"], set()).add(str(row["value"]))
    final_paths = supplied.get("path_prefix") or set(defaults["paths"])
    final_ports = supplied.get("port") or {str(p) for p in defaults["ports"]}
    final_methods = supplied.get("method") or set(defaults["methods"])
    final_engines = supplied.get("engine") or set(defaults["engines"])
    for path in final_paths:
        if not path.startswith("/"):
            raise bad_request("Path prefixes must start with '/'")
    for engine in final_engines:
        if not scan_engine_supported(asset.type, engine):
            raise bad_request(f"Engine {engine} is not compatible with {asset.type} assets")
    for kind, values in (
        ("path_prefix", final_paths),
        ("port", final_ports),
        ("method", final_methods),
        ("engine", final_engines),
    ):
        for value in sorted(values):
            db.add(AuthorizationScope(authorization_id=authorization.id, kind=kind, value=str(value)))
    record_audit(
        db,
        action="authorization.requested",
        entity_type="authorization",
        entity_id=authorization.id,
        organization_id=org_id,
        actor=user,
        request=request,
        metadata={"asset_id": asset.id, "profile": profile},
    )
    db.flush()
    return authorization


def scopes_of(db: Session, authorization: Authorization) -> dict[str, list[str]]:
    rows = db.execute(
        select(AuthorizationScope).where(AuthorizationScope.authorization_id == authorization.id)
    ).scalars().all()
    result: dict[str, list[str]] = {}
    for row in rows:
        result.setdefault(row.kind, []).append(row.value)
    return result


def scope_rules(db: Session, authorization: Authorization) -> ScopeRules:
    scopes = scopes_of(db, authorization)
    return ScopeRules(
        path_prefixes=scopes.get("path_prefix") or ["/"],
        ports=[int(p) for p in scopes.get("port") or DEFAULT_PORTS],
        methods=scopes.get("method") or ["GET", "HEAD", "OPTIONS"],
        engines=scopes.get("engine") or [],
    )


def authorization_is_active(authorization: Authorization) -> bool:
    if authorization.status != AuthorizationStatus.APPROVED:
        return False
    if authorization.revoked_at is not None:
        return False
    expires = _aware(authorization.expires_at)
    return expires is None or expires > _now()


def find_active_authorization(db: Session, asset_id: str, *, engine: str | None = None) -> Authorization | None:
    rows = (
        db.execute(
            select(Authorization)
            .where(Authorization.asset_id == asset_id, Authorization.status == AuthorizationStatus.APPROVED)
            .order_by(Authorization.approved_at.desc())
        )
        .scalars()
        .all()
    )
    for authorization in rows:
        if not authorization_is_active(authorization):
            continue
        if engine is not None:
            engines = scopes_of(db, authorization).get("engine", [])
            if engines and engine not in engines:
                continue
        return authorization
    return None


def assert_scan_allowed(db: Session, assessment: Assessment, engine: str) -> Authorization:
    asset = db.get(Asset, assessment.asset_id)
    if asset is None or asset.deleted_at is not None:
        raise not_found("Asset")
    if asset.verification_status != VerificationStatus.VERIFIED:
        raise ApiError(409, "asset_not_verified", "Asset ownership must be verified before scanning.")
    if not scan_engine_supported(asset.type, engine):
        raise ApiError(422, "engine_not_supported", f"{engine} cannot scan {asset.type} assets")
    rows = (
        db.execute(
            select(Authorization)
            .where(
                Authorization.asset_id == assessment.asset_id,
                Authorization.status == AuthorizationStatus.APPROVED,
                Authorization.revoked_at.is_(None),
            )
            .order_by(Authorization.approved_at.desc())
        )
        .scalars()
        .all()
    )
    for authorization in rows:
        if not authorization_is_active(authorization):
            continue
        scopes = scopes_of(db, authorization)
        engines = scopes.get("engine", [])
        if engine not in engines and engines:
            continue
        if assessment.authorization_id and authorization.id != assessment.authorization_id:
            continue
        return authorization
    raise ApiError(
        409,
        "authorization_required",
        "No active testing authorization covers this engine. An owner or security admin must approve the scope.",
        details={"engine": engine, "profile": assessment.profile},
    )


def approve_authorization(
    db: Session,
    *,
    authorization: Authorization,
    approver: User,
    approve: bool,
    note: str | None,
    request: Request | None = None,
) -> Authorization:
    if authorization.requested_by == approver.id:
        raise forbidden("A second person must approve testing authorization (separation of duties)")
    if approve:
        if authorization.status == AuthorizationStatus.APPROVED:
            raise bad_request("Authorization is already approved")
        authorization.status = AuthorizationStatus.APPROVED.value
        authorization.approved_by = approver.id
        authorization.approved_at = _now()
        if authorization.expires_at is None:
            authorization.expires_at = _now() + timedelta(days=30)
    else:
        authorization.status = AuthorizationStatus.REVOKED.value
        authorization.revoked_at = _now()
    record_audit(
        db,
        action="authorization.approved" if approve else "authorization.revoked",
        entity_type="authorization",
        entity_id=authorization.id,
        organization_id=authorization.organization_id,
        actor=approver,
        request=request,
        metadata={"profile": authorization.profile, "note": note},
    )
    db.flush()
    return authorization
