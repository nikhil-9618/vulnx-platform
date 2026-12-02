"""Asset ownership verification using DNS TXT or an HTTP well-known file."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

import dns.exception
import dns.resolver
import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import AssetType, VerificationStatus
from app.core.crypto import decrypt_json, encrypt_json
from app.core.errors import bad_request
from app.models import Asset, AssetVerification
from app.services.net_guard import ScopeRules, UnsafeTarget, safe_get, validate_target_url

DNS_PREFIX = "_vulnx-challenge"
HTTP_PATH = "/.well-known/vulnx-verification.txt"
MANUAL_TYPES = {AssetType.ANDROID, AssetType.IOS, AssetType.CONTAINER}


def _host(asset: Asset) -> str:
    from urllib.parse import urlsplit

    if asset.type in {AssetType.WEBSITE, AssetType.API}:
        return (urlsplit(asset.identifier).hostname or "").lower()
    if asset.type == AssetType.REPOSITORY:
        if "://" in asset.identifier:
            return (urlsplit(asset.identifier).hostname or "").lower()
        return asset.identifier.split(":")[0].split("/")[0].lower()
    return asset.identifier.lower()


def _origin(asset: Asset) -> tuple[str, int]:
    """Verification must use the asset's own scheme/port, including staging ports."""
    from urllib.parse import urlsplit

    if asset.type in {AssetType.WEBSITE, AssetType.API}:
        parts = urlsplit(asset.identifier)
        scheme = parts.scheme or "https"
        port = parts.port or (443 if scheme == "https" else 80)
        return f"{scheme}://{parts.netloc}", port
    return f"https://{_host(asset)}", 443


def default_method(asset: Asset) -> str:
    if asset.type in MANUAL_TYPES:
        return "manual"
    if asset.type == AssetType.DOMAIN:
        return "dns_txt"
    return "dns_txt"


def start_verification(db: Session, asset: Asset) -> tuple[str, str, str]:
    method = default_method(asset)
    if method == "manual":
        token = ""
        instructions = (
            "Manual review: a security administrator must confirm that your organization controls this build artifact. "
            "Upload a signed artifact provenance record under project metadata, then ask an admin to approve."
        )
    else:
        token = secrets.token_urlsafe(24)
        host = _host(asset)
        if not host:
            raise bad_request("This asset has no verifiable hostname", code="invalid_identifier")
        origin, _port = _origin(asset)
        if method == "dns_txt":
            instructions = (
                f"Create a DNS TXT record named {DNS_PREFIX}.{host} with the value: vulnx-verify={token}\n"
                "DNS propagation can take a few minutes. Then click Verify. Alternatively publish the HTTP file below."
                f"\nPublish a text file at {origin}{HTTP_PATH} containing exactly: vulnx-verify={token}"
            )
        else:
            instructions = (
                f"Publish a text file at {origin}{HTTP_PATH} containing exactly: vulnx-verify={token}\n"
                "Then click Verify."
            )
    asset.verification_method = method
    asset.verification_token_enc = encrypt_json({"token": token}) if token else None
    asset.verification_status = VerificationStatus.PENDING
    db.flush()
    return method, token, instructions


def _token(asset: Asset) -> str:
    if not asset.verification_token_enc:
        raise bad_request("Start verification before confirming it", code="verification_not_started")
    return decrypt_json(asset.verification_token_enc).get("token", "")


def _check_dns(asset: Asset, token: str) -> tuple[bool, dict]:
    host = _host(asset)
    record = f"{DNS_PREFIX}.{host}"
    try:
        answers = dns.resolver.resolve(record, "TXT", lifetime=6)
        values = ["".join(part.decode() if isinstance(part, bytes) else str(part) for part in rdata.strings) for rdata in answers]
    except (dns.exception.DNSException, Exception) as exc:  # noqa: BLE001 - reported as evidence
        return False, {"record": record, "error": type(exc).__name__, "detail": str(exc)[:300]}
    expected = f"vulnx-verify={token}"
    return any(value.strip() == expected for value in values), {"record": record, "found_values": values[:5]}


def _check_http(asset: Asset, token: str) -> tuple[bool, dict]:
    origin, port = _origin(asset)
    url = f"{origin}{HTTP_PATH}"
    scope = ScopeRules(path_prefixes=["/"], ports=[port], methods=["GET"])
    try:
        validate_target_url(url, scope=scope, allow_private=settings.allow_private_targets)
        with httpx.Client(timeout=8, headers={"User-Agent": settings.user_agent}) as client:
            response = safe_get(client, url, scope=scope)
        body = response.text[:2000].strip()
        return body == f"vulnx-verify={token}", {
            "url": url,
            "status_code": response.status_code,
            "matched": body.startswith("vulnx-verify="),
        }
    except (UnsafeTarget, httpx.HTTPError) as exc:
        return False, {"url": url, "error": type(exc).__name__, "detail": str(exc)[:300]}


def confirm_verification(db: Session, asset: Asset, method: str, actor_id: str) -> AssetVerification:
    token = _token(asset)
    if method == "manual":
        raise bad_request("Manual verification must be approved by a security administrator", code="manual_required")
    if method == "dns_txt":
        ok, evidence = _check_dns(asset, token)
    elif method == "http_file":
        ok, evidence = _check_http(asset, token)
    else:
        raise bad_request("Unsupported verification method", code="invalid_method")

    asset.verification_status = VerificationStatus.VERIFIED if ok else VerificationStatus.FAILED
    asset.verified_at = datetime.now(timezone.utc) if ok else None
    record = AssetVerification(
        asset_id=asset.id,
        method=method,
        status="verified" if ok else "failed",
        evidence=evidence,
        verified_by=actor_id,
    )
    db.add(record)
    db.flush()
    return record


def approve_manual(db: Session, asset: Asset, actor_id: str, evidence_note: str) -> AssetVerification:
    if asset.type not in MANUAL_TYPES:
        raise bad_request("Manual approval is only available for mobile and container artifacts", code="invalid_method")
    asset.verification_status = VerificationStatus.VERIFIED
    asset.verification_method = "manual"
    asset.verified_at = datetime.now(timezone.utc)
    record = AssetVerification(
        asset_id=asset.id,
        method="manual",
        status="verified",
        evidence={"note": evidence_note[:1000], "approved_by": actor_id},
        verified_by=actor_id,
    )
    db.add(record)
    db.flush()
    return record


def http_path() -> str:
    return HTTP_PATH
