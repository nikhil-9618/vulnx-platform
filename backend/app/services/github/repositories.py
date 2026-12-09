"""GitHub repository access and repository scanning.

A repository is only scanned after the organization explicitly confirms it, and
the scan runs through the normal authorization + assessment pipeline so the same
scope checks apply as for any other asset.
"""
from __future__ import annotations

import logging
import shutil
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import AssessmentProfile, AssessmentState, AssetType, AuthorizationStatus, VerificationStatus
from app.core.db import utcnow
from app.core.errors import ApiError, bad_request, not_found
from app.models import Asset, Assessment, Authorization, AuthorizationScope, Repository, ScanJob, User
from app.services.artifacts import MAX_UPLOAD_BYTES, _safe_extract
from app.services.integrations import http
from app.services.queue import enqueue_assessment

logger = logging.getLogger("vulnx.github")

REPO_ENGINES = ["gitleaks", "semgrep", "osv"]


def api_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def list_remote_repositories(token: str) -> list[dict]:
    """Repositories the connected account can read. Paginated, newest first."""
    result = http.request(
        "GET",
        f"{settings.github_api_url.rstrip('/')}/user/repos",
        params={"per_page": 100, "sort": "updated", "affiliation": "owner,collaborator,organization_member"},
        headers=api_headers(token),
        timeout=20,
    )
    if not result.ok or not isinstance(result.body, list):
        raise ApiError(502, "github_repositories_failed", "Could not list GitHub repositories.", details={"status": result.status_code})
    return [
        {
            "id": str(item.get("id")),
            "full_name": item.get("full_name"),
            "private": bool(item.get("private")),
            "default_branch": item.get("default_branch") or "main",
            "html_url": item.get("html_url"),
            "language": item.get("language"),
            "updated_at": item.get("updated_at"),
        }
        for item in result.body
    ]


def sync_repositories(db: Session, *, org_id: str, connection_id: str, token: str) -> list[Repository]:
    remote = list_remote_repositories(token)
    existing = {
        row.external_id: row
        for row in db.execute(select(Repository).where(Repository.organization_id == org_id)).scalars().all()
    }
    rows: list[Repository] = []
    for item in remote:
        row = existing.get(item["id"])
        if row is None:
            row = Repository(
                organization_id=org_id,
                connection_id=connection_id,
                external_id=item["id"],
                full_name=item["full_name"],
                private=item["private"],
                default_branch=item["default_branch"],
                html_url=item["html_url"],
                language=item["language"],
                metadata_json={"updated_at": item["updated_at"]},
            )
            db.add(row)
        else:
            row.full_name = item["full_name"]
            row.private = item["private"]
            row.default_branch = item["default_branch"]
            row.html_url = item["html_url"]
            row.language = item["language"]
        rows.append(row)
    db.flush()
    return rows


def download_tarball(token: str, full_name: str, branch: str, destination: Path) -> Path:
    content, error = http.download(
        f"{settings.github_api_url.rstrip('/')}/repos/{full_name}/tarball/{branch}",
        headers=api_headers(token),
        timeout=60,
        max_bytes=MAX_UPLOAD_BYTES,
    )
    if content is None:
        if error == "artifact_too_large":
            raise ApiError(413, "artifact_too_large", "Repository archive is too large for a scan.")
        raise ApiError(502, "github_download_failed", "Could not download the repository archive.", details={"error": error})
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)
    return destination


def _authorization(db: Session, *, asset: Asset, org_id: str, user: User, attestation: str) -> Authorization:
    """Create the approved authorization that this OAuth-confirmed scan needs."""
    authorization = Authorization(
        asset_id=asset.id,
        organization_id=org_id,
        status=AuthorizationStatus.APPROVED.value,
        profile=AssessmentProfile.SAST.value,
        attestation=attestation,
        requested_by=user.id,
        approved_by=user.id,
        approved_at=utcnow(),
        expires_at=utcnow() + timedelta(days=30),
        limits={"max_requests": 0, "requests_per_second": 0, "max_duration_seconds": settings.scan_timeout_seconds},
    )
    db.add(authorization)
    db.flush()
    for engine in REPO_ENGINES:
        db.add(AuthorizationScope(authorization_id=authorization.id, kind="engine", value=engine))
    db.add(AuthorizationScope(authorization_id=authorization.id, kind="path_prefix", value="/"))
    db.flush()
    return authorization


def scan_repository(db: Session, *, org_id: str, repository_id: str, user: User, confirm: bool, attestation: str) -> Assessment:
    repository = db.get(Repository, repository_id)
    if repository is None or repository.organization_id != org_id:
        raise not_found("Repository")
    if not confirm:
        raise ApiError(
            409,
            "explicit_authorization_required",
            "Confirm that you own or are authorized to test this repository before scanning.",
        )
    from app.services.integrations import manager

    token, _login = manager.github_token(db, org_id)
    if not token:
        raise ApiError(409, "github_not_connected", "Connect GitHub before scanning a repository.")

    asset = db.get(Asset, repository.asset_id) if repository.asset_id else None
    if asset is None:
        asset = Asset(
            organization_id=org_id,
            name=repository.full_name[:160],
            type=AssetType.REPOSITORY.value,
            identifier=repository.html_url or f"https://github.com/{repository.full_name}",
            environment="production",
            criticality="high",
            verification_status=VerificationStatus.VERIFIED.value,
            verification_method="github_oauth",
            verified_at=utcnow(),
            data_classification="confidential",
            metadata_json={"provider": "github", "repository": repository.full_name, "private": repository.private},
            created_by=user.id,
        )
        db.add(asset)
        db.flush()
        repository.asset_id = asset.id
    repository.authorized_by = user.id
    repository.authorized_at = utcnow()

    root = settings.storage_path / "artifacts" / org_id / asset.id
    source_dir = root / "source"
    if source_dir.exists():
        shutil.rmtree(source_dir, ignore_errors=True)
    archive = root / "artifact.tar.gz"
    if archive.exists():
        archive.unlink()
    download_tarball(token, repository.full_name, repository.default_branch, archive)
    extracted = _safe_extract(archive, source_dir)
    asset.metadata_json = {
        **(asset.metadata_json or {}),
        "local_path": str(source_dir),
        "stored_path": str(source_dir),
        "extracted_files": extracted,
        "source": "github",
        "repository": repository.full_name,
        "downloaded_at": utcnow().isoformat(),
    }
    db.flush()

    authorization = _authorization(
        db,
        asset=asset,
        org_id=org_id,
        user=user,
        attestation=attestation[:2000] or "I confirm this repository belongs to my organization and may be scanned.",
    )
    assessment = Assessment(
        organization_id=org_id,
        asset_id=asset.id,
        authorization_id=authorization.id,
        name=f"Repository scan: {repository.full_name}"[:160],
        profile=AssessmentProfile.SAST.value,
        engines=list(REPO_ENGINES),
        state=AssessmentState.QUEUED.value,
        created_by=user.id,
        queued_at=utcnow(),
    )
    db.add(assessment)
    db.flush()
    for engine in REPO_ENGINES:
        db.add(ScanJob(assessment_id=assessment.id, organization_id=org_id, engine=engine))
    repository.last_scanned_at = utcnow()
    db.commit()
    enqueue_assessment(assessment.id)
    logger.info("repository scan queued", extra={"assessment": assessment.id, "engine_count": len(REPO_ENGINES)})
    return assessment


def disconnect(db: Session, *, org_id: str, connection_id: str) -> bool:
    from app.core.crypto import decrypt_str
    from app.models import GitHubConnection
    from app.services.github import oauth

    connection = db.get(GitHubConnection, connection_id)
    if connection is None or connection.organization_id != org_id:
        raise not_found("GitHub connection")
    try:
        oauth.revoke_remote(decrypt_str(connection.access_token_enc))
    except Exception:  # noqa: BLE001 - local disconnect must still work
        logger.info("remote GitHub revoke failed")
    connection.revoked_at = utcnow()
    connection.access_token_enc = ""
    db.flush()
    return True
