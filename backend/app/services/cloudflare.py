"""Cloudflare read-only integration (zones, DNS records, health).

Only GET requests exist here: VulnX never creates, edits or deletes DNS records.
DNS data is returned only for hosts that the organization already registered as an
asset, so discovery stays inside the authorized scope.
"""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import AssetType
from app.core.errors import ApiError, bad_request, forbidden
from app.models import Asset
from app.services.integrations import credentials, http

logger = logging.getLogger("vulnx.cloudflare")


def _token(db: Session, org_id: str) -> str:
    resolved = credentials.resolve(db, org_id, "cloudflare")
    token = resolved.get("api_token")
    if not token:
        raise ApiError(409, "integration_not_configured", "Cloudflare API token is not configured for this organization.")
    return token


def _get(db: Session, org_id: str, path: str, params: dict | None = None) -> dict:
    token = _token(db, org_id)
    result = http.request(
        "GET",
        f"{settings.cloudflare_api_url.rstrip('/')}{path}",
        headers={"Authorization": f"Bearer {token}"},
        params=params,
        timeout=10,
    )
    if not result.ok:
        raise ApiError(502, "cloudflare_request_failed", "Cloudflare API request failed.", details={"status": result.status_code})
    body = result.body if isinstance(result.body, dict) else {}
    if not body.get("success", False):
        errors = body.get("errors") or []
        raise ApiError(502, "cloudflare_request_failed", "Cloudflare reported an error.", details={"errors": errors[:3]})
    return body


def zones(db: Session, org_id: str) -> list[dict]:
    body = _get(db, org_id, "/zones", {"per_page": 50})
    return [
        {
            "id": zone.get("id"),
            "name": zone.get("name"),
            "status": zone.get("status"),
            "paused": zone.get("paused"),
            "type": zone.get("type"),
        }
        for zone in body.get("result", []) or []
    ]


def zone_for_host(db: Session, org_id: str, host: str) -> dict | None:
    host = host.lower().strip(".")
    for zone in zones(db, org_id):
        name = str(zone.get("name") or "").lower()
        if name and (host == name or host.endswith(f".{name}")):
            return zone
    return None


def _authorized_host(db: Session, org_id: str, host: str) -> None:
    """Only hosts that exist as organization assets may be inspected."""
    rows = db.execute(
        select(Asset).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None))
    ).scalars().all()
    target = host.lower()
    for asset in rows:
        if asset.type not in {AssetType.DOMAIN.value, AssetType.WEBSITE.value, AssetType.API.value}:
            continue
        identifier = str(asset.identifier).lower()
        asset_host = identifier.split("://")[-1].split("/")[0].split(":")[0]
        if asset_host == target or target.endswith(f".{asset_host}"):
            return
    raise forbidden("DNS insight is limited to domains registered as assets in this organization.")


def dns_records(db: Session, org_id: str, host: str) -> dict:
    host = host.lower().strip()
    if not host or "://" in host or " " in host:
        raise bad_request("Provide a bare hostname, for example www.example.com")
    _authorized_host(db, org_id, host)
    zone = zone_for_host(db, org_id, host)
    if zone is None:
        return {"host": host, "zone": None, "records": [], "note": "No Cloudflare zone matches this host."}
    body = _get(db, org_id, f"/zones/{zone['id']}/dns_records", {"per_page": 100, "name": host})
    records = [
        {
            "name": record.get("name"),
            "type": record.get("type"),
            "content": record.get("content"),
            "proxied": record.get("proxied"),
            "ttl": record.get("ttl"),
        }
        for record in body.get("result", []) or []
    ]
    return {
        "host": host,
        "zone": zone,
        "records": records,
        "note": "Read-only view. VulnX never modifies DNS records.",
    }
