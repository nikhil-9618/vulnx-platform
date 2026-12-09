"""Credential resolution and encryption for integrations.

Precedence: organization row (encrypted) > environment default. Secrets are
encrypted with the platform key before they touch the database, and only masked
values ever leave the API.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.crypto import decrypt_json, encrypt_json
from app.core.errors import bad_request
from app.models import Integration
from app.services.integrations import catalog


@dataclass
class ResolvedConfig:
    provider: catalog.Provider
    values: dict[str, str]
    source: str
    row: Integration | None

    @property
    def configured(self) -> bool:
        return not self.missing

    @property
    def missing(self) -> list[str]:
        return [f.name for f in self.provider.required_fields if not str(self.values.get(f.name, "")).strip()]

    @property
    def enabled(self) -> bool:
        return True if self.row is None else bool(self.row.enabled)

    def get(self, key: str, default: str = "") -> str:
        return str(self.values.get(key) or default)


def env_values(provider: catalog.Provider) -> dict[str, str]:
    values: dict[str, str] = {}
    for item in provider.fields:
        if item.env and hasattr(settings, item.env):
            raw = getattr(settings, item.env)
            values[item.name] = str(raw or "")
    return values


def resolve(db: Session, org_id: str | None, provider_id: str) -> ResolvedConfig:
    provider = catalog.get(provider_id)
    if provider is None:
        raise bad_request(f"Unknown integration provider: {provider_id}", code="unknown_provider")
    row = None
    if org_id:
        row = db.execute(
            select(Integration).where(Integration.organization_id == org_id, Integration.kind == provider_id)
        ).scalar_one_or_none()
    values = env_values(provider)
    source = "environment" if any(values.values()) else "none"
    if row is not None:
        stored = decrypt_json(row.config_enc)
        overrides = {k: str(v) for k, v in stored.items() if isinstance(v, (str, int, float)) and str(v).strip()}
        if overrides:
            values.update(overrides)
            source = "org"
    return ResolvedConfig(provider=provider, values=values, source=source, row=row)


def masked(db: Session, config: ResolvedConfig) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in config.provider.fields:
        value = str(config.values.get(item.name, "") or "")
        if not value:
            continue
        if item.secret:
            out[item.name] = f"{'*' * 8}{value[-4:]}" if len(value) > 8 else "*" * len(value)
        else:
            out[item.name] = value[:200]
    return out


def save(db: Session, *, org_id: str, provider_id: str, values: dict[str, str], enabled: bool, actor_id: str) -> Integration:
    provider = catalog.get(provider_id)
    if provider is None:
        raise bad_request(f"Unknown integration provider: {provider_id}", code="unknown_provider")
    if not provider.configurable:
        raise bad_request(f"{provider.name} needs no organization credentials", code="not_configurable")
    allowed = {f.name for f in provider.fields}
    clean = {
        key: str(value).strip()[:4000]
        for key, value in values.items()
        if key in allowed and value is not None and str(value).strip()
    }
    row = db.execute(
        select(Integration).where(Integration.organization_id == org_id, Integration.kind == provider_id)
    ).scalar_one_or_none()
    merged: dict[str, str] = {}
    if row is not None:
        merged.update({k: v for k, v in decrypt_json(row.config_enc).items() if isinstance(v, str)})
    merged.update(clean)
    missing = [f.label for f in provider.required_fields if not merged.get(f.name)]
    if missing:
        raise bad_request(f"Missing required fields: {', '.join(missing)}", code="missing_credentials")
    if row is None:
        row = Integration(
            organization_id=org_id,
            kind=provider_id,
            name=provider.name,
            config_enc=encrypt_json(merged),
            enabled=enabled,
            created_by=actor_id,
            status="unverified",
        )
        db.add(row)
    else:
        row.config_enc = encrypt_json(merged)
        row.enabled = enabled
        row.status = "unverified"
    db.flush()
    return row


def remove(db: Session, *, org_id: str, provider_id: str) -> bool:
    row = db.execute(
        select(Integration).where(Integration.organization_id == org_id, Integration.kind == provider_id)
    ).scalar_one_or_none()
    if row is None:
        return False
    db.delete(row)
    db.flush()
    return True
