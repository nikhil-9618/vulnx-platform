"""Integration manager: status, configuration, testing and audit.

The manager is the only place that answers "is this integration working?", and it
answers from stored health-check results produced by live calls, never from the
mere presence of a credential.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str
from app.core.db import utcnow
from app.core.errors import not_found
from app.models import GitHubConnection, IntegrationCheck
from app.services.integrations import catalog, credentials, health

DEFAULT_MAX_AGE_SECONDS = 120
STATUS_CONNECTED = "connected"
STATUS_ERROR = "error"
STATUS_UNCONFIGURED = "unconfigured"
STATUS_UNVERIFIED = "unverified"
STATUS_DISABLED = "disabled"


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def github_token(db: Session, org_id: str) -> tuple[str, str | None]:
    """Return the token and login of the newest active GitHub connection."""
    row = db.execute(
        select(GitHubConnection)
        .where(GitHubConnection.organization_id == org_id, GitHubConnection.revoked_at.is_(None))
        .order_by(GitHubConnection.connected_at.desc())
    ).scalars().first()
    if row is None:
        return "", None
    try:
        return decrypt_str(row.access_token_enc), row.login
    except Exception:  # noqa: BLE001 - a rotated key must not break the dashboard
        return "", None


def _is_configured(provider: catalog.Provider, config: credentials.ResolvedConfig) -> bool:
    """True when a live call can be attempted.

    GitHub credentials come from the OAuth connection, so a stored token is the
    requirement; for every other provider the catalog's required fields decide.
    """
    if provider.id == "github":
        return bool(config.values.get("access_token"))
    return not config.missing


def _config_for(db: Session, org_id: str | None, provider_id: str) -> credentials.ResolvedConfig:
    """Resolve credentials, then fill in anything that lives outside the form."""
    config = credentials.resolve(db, org_id, provider_id)
    if not org_id or provider_id not in {"github", "github_advisories"}:
        return config
    token, login = github_token(db, org_id)
    if provider_id == "github":
        config.values["access_token"] = token
        if login:
            config.values["login"] = login
    elif not config.values.get("token"):
        config.values["token"] = token
    return config


def latest_checks(db: Session, org_id: str | None, providers: list[str]) -> dict[str, list[IntegrationCheck]]:
    rows = db.execute(
        select(IntegrationCheck)
        .where(IntegrationCheck.organization_id == org_id, IntegrationCheck.provider.in_(providers))
        .order_by(IntegrationCheck.checked_at.desc())
        .limit(500)
    ).scalars().all()
    grouped: dict[str, list[IntegrationCheck]] = {}
    for row in rows:
        grouped.setdefault(row.provider, []).append(row)
    return grouped


def record(db: Session, *, org_id: str | None, provider_id: str, result: health.HealthResult, source: str) -> IntegrationCheck:
    row = IntegrationCheck(
        organization_id=org_id,
        provider=provider_id,
        ok=bool(result.ok),
        detail=result.detail[:2000] if result.detail else None,
        latency_ms=max(0, int(result.latency_ms)),
        credential_source=source,
        checked_at=utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def _status_for(provider: catalog.Provider, config: credentials.ResolvedConfig, checks: list[IntegrationCheck]) -> tuple[str, IntegrationCheck | None, IntegrationCheck | None]:
    last = checks[0] if checks else None
    last_ok = next((row for row in checks if row.ok), None)
    if not _is_configured(provider, config):
        return STATUS_UNCONFIGURED, last, last_ok
    if not config.enabled:
        return STATUS_DISABLED, last, last_ok
    if last is None:
        return STATUS_UNVERIFIED, None, None
    return (STATUS_CONNECTED if last.ok else STATUS_ERROR), last, last_ok


def statuses(
    db: Session,
    org_id: str | None,
    *,
    refresh: bool = False,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    provider_ids: list[str] | None = None,
) -> list[dict]:
    providers = [p for p in catalog.CATALOG if not provider_ids or p.id in provider_ids]
    configs = {p.id: _config_for(db, org_id, p.id) for p in providers}
    checks = latest_checks(db, org_id, [p.id for p in providers])

    if refresh:
        now = utcnow()
        pending = []
        for provider in providers:
            config = configs[provider.id]
            if not _is_configured(provider, config):
                continue
            last = (checks.get(provider.id) or [None])[0]
            last_at = _aware(last.checked_at) if last else None
            if last_at is None or now - last_at > timedelta(seconds=max_age_seconds):
                pending.append(config)
        if pending:
            with ThreadPoolExecutor(max_workers=min(8, len(pending))) as pool:
                results = list(pool.map(health.run_check, pending))
            for config, result in zip(pending, results, strict=True):
                record(db, org_id=org_id, provider_id=config.provider.id, result=result, source=config.source)
            db.commit()
            checks = latest_checks(db, org_id, [p.id for p in providers])

    payload = []
    for provider in providers:
        config = configs[provider.id]
        state, last, last_ok = _status_for(provider, config, checks.get(provider.id, []))
        payload.append(
            {
                "id": provider.id,
                "name": provider.name,
                "category": provider.category,
                "category_label": catalog.CATEGORY_LABELS.get(provider.category, provider.category),
                "description": provider.description,
                "docs_url": provider.docs_url,
                "status": state,
                "configured": _is_configured(provider, config),
                "enabled": config.enabled,
                "configurable": provider.configurable,
                "toggleable": provider.toggleable,
                "credential_source": config.source,
                "missing_fields": config.missing,
                "note": provider.note,
                "tags": list(provider.tags),
                "fields": [
                    {
                        "name": f.name,
                        "label": f.label,
                        "required": f.required,
                        "secret": f.secret,
                        "placeholder": f.placeholder,
                        "help": f.help,
                    }
                    for f in provider.fields
                ],
                "values": credentials.masked(config),
                "last_checked_at": last.checked_at if last else None,
                "last_ok_at": last_ok.checked_at if last_ok else None,
                "last_error": (last.detail if last and not last.ok else None),
                "last_detail": last.detail if last else None,
                "latency_ms": last.latency_ms if last else None,
            }
        )
    return payload


def status_for(db: Session, org_id: str, provider_id: str, *, refresh: bool = True) -> dict:
    try:
        return statuses(db, org_id, refresh=refresh, provider_ids=[provider_id])[0]
    except IndexError as exc:  # pragma: no cover - catalog guarantees the id
        raise not_found("Integration provider") from exc


def test(db: Session, org_id: str, provider_id: str) -> tuple[health.HealthResult, str]:
    config = _config_for(db, org_id, provider_id)
    result = health.run_check(config)
    record(db, org_id=org_id, provider_id=provider_id, result=result, source=config.source)
    if config.row is not None:
        config.row.status = STATUS_CONNECTED if result.ok else STATUS_ERROR
        config.row.last_tested_at = utcnow()
    db.commit()
    return result, config.source


def configure(db: Session, *, org_id: str, provider_id: str, values: dict[str, str], enabled: bool, actor_id: str):
    row = credentials.save(db, org_id=org_id, provider_id=provider_id, values=values, enabled=enabled, actor_id=actor_id)
    db.flush()
    return row


def toggle(db: Session, *, org_id: str, provider_id: str, enabled: bool) -> bool:
    row = credentials.resolve(db, org_id, provider_id).row
    if row is None:
        raise not_found("Integration configuration")
    row.enabled = enabled
    db.flush()
    return enabled


def delete(db: Session, *, org_id: str, provider_id: str) -> bool:
    return credentials.remove(db, org_id=org_id, provider_id=provider_id)
