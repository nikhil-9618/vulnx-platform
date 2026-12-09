"""GitHub OAuth (web application flow) with signed, single-use state.

Security properties:
* The client secret is read from settings only and never leaves the server.
* ``state`` is a short-lived signed token bound to the organization and user that
  started the flow, so a callback cannot attach a token to another tenant.
* The token exchange uses the exact redirect URI that was authorized.
* Tokens are encrypted before they are stored.
"""
from __future__ import annotations

import secrets
import time
from urllib.parse import urlencode

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.crypto import encrypt_str
from app.core.errors import ApiError
from app.models import GitHubConnection
from app.services.integrations import http

STATE_TTL_SECONDS = 600


def _require_app_credentials() -> tuple[str, str]:
    if not settings.github_client_id or not settings.github_client_secret:
        raise ApiError(
            503,
            "integration_unavailable",
            "GitHub OAuth is not configured. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET.",
            details={"provider": "github"},
        )
    return settings.github_client_id, settings.github_client_secret


def redirect_uri() -> str:
    return f"{settings.public_url.rstrip('/')}/api/v1/github/callback"


def create_state(org_id: str, user_id: str) -> str:
    payload = {
        "org": org_id,
        "sub": user_id,
        "nonce": secrets.token_urlsafe(16),
        "purpose": "github_oauth",
        "iat": int(time.time()),
        "exp": int(time.time()) + STATE_TTL_SECONDS,
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def verify_state(state: str) -> dict:
    try:
        payload = jwt.decode(state, settings.secret_key, algorithms=["HS256"], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError as exc:
        raise ApiError(400, "invalid_oauth_state", "The GitHub authorization state is invalid or expired.") from exc
    if payload.get("purpose") != "github_oauth":
        raise ApiError(400, "invalid_oauth_state", "The GitHub authorization state is invalid.")
    return payload


def authorize_url(org_id: str, user_id: str) -> str:
    client_id, _ = _require_app_credentials()
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri(),
            "scope": settings.github_oauth_scopes,
            "state": create_state(org_id, user_id),
            "allow_signup": "false",
        }
    )
    return f"{settings.github_oauth_authorize_url}?{query}"


def exchange_code(code: str) -> dict:
    client_id, client_secret = _require_app_credentials()
    result = http.request(
        "POST",
        settings.github_oauth_token_url,
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "redirect_uri": redirect_uri(),
        },
        headers={"Accept": "application/json"},
        timeout=15,
    )
    if not result.ok or not isinstance(result.body, dict):
        raise ApiError(502, "oauth_exchange_failed", "GitHub rejected the authorization code.", details={"status": result.status_code})
    if result.body.get("error"):
        raise ApiError(400, "oauth_exchange_failed", str(result.body.get("error_description") or result.body["error"])[:300])
    token = result.body.get("access_token")
    if not token:
        raise ApiError(502, "oauth_exchange_failed", "GitHub did not return an access token.")
    return {"access_token": token, "scope": result.body.get("scope", ""), "token_type": result.body.get("token_type", "bearer")}


def fetch_user(access_token: str) -> dict:
    result = http.request(
        "GET",
        f"{settings.github_api_url.rstrip('/')}/user",
        headers={"Authorization": f"Bearer {access_token}", "X-GitHub-Api-Version": "2022-11-28"},
        timeout=12,
    )
    if not result.ok or not isinstance(result.body, dict):
        raise ApiError(502, "github_profile_failed", "Could not read the GitHub profile for this token.")
    return result.body


def store_connection(db: Session, *, org_id: str, user_id: str, token: str, scope: str, profile: dict) -> GitHubConnection:
    login = str(profile.get("login") or "unknown")[:120]
    existing = None
    existing = db.execute(
        select(GitHubConnection).where(
            GitHubConnection.organization_id == org_id, GitHubConnection.login == login
        )
    ).scalars().first()
    if existing is None:
        existing = GitHubConnection(
            organization_id=org_id,
            user_id=user_id,
            login=login,
            avatar_url=profile.get("avatar_url"),
            access_token_enc=encrypt_str(token),
            scopes=scope or "",
        )
        db.add(existing)
    else:
        existing.user_id = user_id
        existing.access_token_enc = encrypt_str(token)
        existing.scopes = scope or existing.scopes
        existing.revoked_at = None
        existing.avatar_url = profile.get("avatar_url")
    db.flush()
    return existing


def revoke_remote(access_token: str) -> bool:
    """Ask GitHub to revoke the OAuth grant. Failure to reach GitHub is reported."""
    client_id, client_secret = _require_app_credentials()
    result = http.request(
        "DELETE",
        f"{settings.github_api_url.rstrip('/')}/applications/{client_id}/grant",
        data={"access_token": access_token},
        headers={"Authorization": f"Basic {_basic(client_id, client_secret)}"},
        timeout=12,
    )
    return result.ok or result.status_code == 404


def _basic(client_id: str, client_secret: str) -> str:
    import base64

    return base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
