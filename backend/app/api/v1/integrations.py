"""Third-party integrations and signed outbound webhooks."""
from __future__ import annotations

import json
import secrets

import httpx
from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select

from app.core.crypto import decrypt_json, encrypt_json
from app.core.deps import OrgContext, require
from app.core.errors import bad_request, not_found
from app.models import Integration, Webhook, WebhookDelivery
from app.schemas import IntegrationConfigureIn, IntegrationToggleIn
from app.schemas import (
    IntegrationCreate,
    IntegrationOut,
    WebhookCreate,
    WebhookOut,
    WebhookTestOut,
)
from app.services import cloudflare
from app.services.audit import record_audit
from app.services.integrations import catalog, manager
from app.services.net_guard import UnsafeTarget, validate_public_https_url

router = APIRouter(prefix="/integrations", tags=["integrations"])

PREVIEW_KEYS = {"webhook_url", "url", "channel", "project", "base_url", "host", "username", "from_email", "api_base"}


def _preview(config: dict) -> dict[str, str]:
    preview = {}
    for key, value in config.items():
        if key.lower() in PREVIEW_KEYS and isinstance(value, str):
            preview[key] = value[:200]
    return preview


def _serialize(integration: Integration) -> IntegrationOut:
    config = decrypt_json(integration.config_enc)
    return IntegrationOut(
        id=integration.id, kind=integration.kind, name=integration.name, enabled=integration.enabled,
        status=integration.status, last_tested_at=integration.last_tested_at, config_preview=_preview(config),
    )


@router.get("", response_model=list[IntegrationOut])
def list_integrations(ctx: OrgContext = Depends(require("integrations:read"))):
    rows = ctx.db.execute(
        select(Integration).where(Integration.organization_id == ctx.org_id).order_by(Integration.created_at.desc())
    ).scalars().all()
    return [_serialize(row) for row in rows]


@router.post("", response_model=IntegrationOut, status_code=status.HTTP_201_CREATED)
def create_integration(payload: IntegrationCreate, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    if not payload.config:
        raise bad_request("Integration configuration is required")
    for key in ("url", "webhook_url"):
        if key in payload.config:
            try:
                validate_public_https_url(str(payload.config[key]))
            except UnsafeTarget as exc:
                raise bad_request(f"Integration URL rejected: {exc}", code="unsafe_url") from exc
    integration = Integration(
        organization_id=ctx.org_id, kind=payload.kind, name=payload.name,
        config_enc=encrypt_json(payload.config), enabled=payload.enabled, created_by=ctx.user.id,
    )
    ctx.db.add(integration)
    ctx.db.flush()
    record_audit(ctx.db, action="integration.created", entity_type="integration", entity_id=integration.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"kind": payload.kind})
    ctx.db.commit()
    return _serialize(integration)


@router.delete("/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration(integration_id: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    integration = ctx.db.get(Integration, integration_id)
    if integration is None or integration.organization_id != ctx.org_id:
        raise not_found("Integration")
    ctx.db.delete(integration)
    record_audit(ctx.db, action="integration.deleted", entity_type="integration", entity_id=integration.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.post("/{integration_id}/test")
def test_integration(integration_id: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    integration = ctx.db.get(Integration, integration_id)
    if integration is None or integration.organization_id != ctx.org_id:
        raise not_found("Integration")
    config = decrypt_json(integration.config_enc)
    target = config.get("webhook_url") or config.get("url")
    ok, detail = False, "Unsupported integration type"
    if integration.kind in {"slack", "generic_webhook"} and target:
        try:
            validate_public_https_url(str(target))
            body = {"text": "VulnX integration test"} if integration.kind == "slack" else {"event": "integration.test", "source": "vulnx"}
            with httpx.Client(timeout=8) as client:
                response = client.post(target, json=body, headers={"User-Agent": "VulnX-Integrations/1.0"})
            ok = 200 <= response.status_code < 300
            detail = f"HTTP {response.status_code}"
        except (UnsafeTarget, httpx.HTTPError) as exc:
            detail = f"{type(exc).__name__}: {str(exc)[:200]}"
    integration.status = "healthy" if ok else "error"
    from app.core.db import utcnow

    integration.last_tested_at = utcnow()
    record_audit(ctx.db, action="integration.tested", entity_type="integration", entity_id=integration.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"ok": ok})
    ctx.db.commit()
    return {"ok": ok, "detail": detail}


# --------------------------------------------------------------------------- provider catalog
@router.get("/providers")
def list_providers(refresh: bool = False, ctx: OrgContext = Depends(require("integrations:read"))):
    """Every integration with its real health status.

    ``refresh=true`` runs live checks for credentials that exist and for checks
    older than two minutes. Status never derives from a credential alone.
    """
    return {"providers": manager.statuses(ctx.db, ctx.org_id, refresh=refresh)}


@router.get("/providers/{provider}")
def get_provider(provider: str, refresh: bool = False, ctx: OrgContext = Depends(require("integrations:read"))):
    if catalog.get(provider) is None:
        raise not_found("Integration provider")
    return manager.status_for(ctx.db, ctx.org_id, provider, refresh=refresh)


@router.post("/providers/{provider}/configure")
def configure_provider(provider: str, payload: IntegrationConfigureIn, request: Request,
                       ctx: OrgContext = Depends(require("integrations:manage"))):
    spec = catalog.get(provider)
    if spec is None:
        raise not_found("Integration provider")
    manager.configure(ctx.db, org_id=ctx.org_id, provider_id=provider, values=payload.values,
                      enabled=payload.enabled, actor_id=ctx.user.id)
    record_audit(ctx.db, action="integration.configured", entity_type="integration", entity_id=provider,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"provider": provider, "fields": sorted(payload.values)})
    ctx.db.commit()
    return manager.status_for(ctx.db, ctx.org_id, provider, refresh=True)


@router.post("/providers/{provider}/test")
def test_provider(provider: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    if catalog.get(provider) is None:
        raise not_found("Integration provider")
    result, source = manager.test(ctx.db, ctx.org_id, provider)
    record_audit(ctx.db, action="integration.tested", entity_type="integration", entity_id=provider,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"provider": provider, "ok": result.ok, "credential_source": source})
    ctx.db.commit()
    return {"ok": result.ok, "detail": result.detail, "latency_ms": result.latency_ms,
            "credential_source": source, "status": manager.status_for(ctx.db, ctx.org_id, provider, refresh=False)}


@router.patch("/providers/{provider}/toggle")
def toggle_provider(provider: str, payload: IntegrationToggleIn, request: Request,
                    ctx: OrgContext = Depends(require("integrations:manage"))):
    if catalog.get(provider) is None:
        raise not_found("Integration provider")
    enabled = manager.toggle(ctx.db, org_id=ctx.org_id, provider_id=provider, enabled=payload.enabled)
    record_audit(ctx.db, action="integration.toggled", entity_type="integration", entity_id=provider,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"provider": provider, "enabled": enabled})
    ctx.db.commit()
    return {"provider": provider, "enabled": enabled}


@router.delete("/providers/{provider}", status_code=status.HTTP_204_NO_CONTENT)
def delete_provider(provider: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    if catalog.get(provider) is None:
        raise not_found("Integration provider")
    manager.delete(ctx.db, org_id=ctx.org_id, provider_id=provider)
    record_audit(ctx.db, action="integration.credentials_removed", entity_type="integration", entity_id=provider,
                 organization_id=ctx.org_id, actor=ctx.user, request=request, metadata={"provider": provider})
    ctx.db.commit()


# --------------------------------------------------------------------------- cloudflare (read-only)
@router.get("/cloudflare/zones")
def cloudflare_zones(ctx: OrgContext = Depends(require("integrations:read"))):
    return {"zones": cloudflare.zones(ctx.db, ctx.org_id)}


@router.get("/cloudflare/dns")
def cloudflare_dns(host: str, ctx: OrgContext = Depends(require("integrations:read"))):
    return cloudflare.dns_records(ctx.db, ctx.org_id, host)


# --------------------------------------------------------------------------- webhooks
@router.get("/webhooks/list", response_model=list[WebhookOut])
def list_webhooks(ctx: OrgContext = Depends(require("integrations:read"))):
    rows = ctx.db.execute(
        select(Webhook).where(Webhook.organization_id == ctx.org_id).order_by(Webhook.created_at.desc())
    ).scalars().all()
    return [
        WebhookOut(
            id=w.id, url=w.url, events=w.events, enabled=w.enabled, failure_count=w.failure_count,
            last_status=w.last_status, last_delivery_at=w.last_delivery_at,
        )
        for w in rows
    ]


@router.post("/webhooks", response_model=WebhookOut, status_code=status.HTTP_201_CREATED)
def create_webhook(payload: WebhookCreate, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    try:
        validate_public_https_url(payload.url)
    except UnsafeTarget as exc:
        raise bad_request(f"Webhook URL rejected: {exc}", code="unsafe_url") from exc
    secret = f"whsec_{secrets.token_urlsafe(32)}"
    webhook = Webhook(
        organization_id=ctx.org_id, url=payload.url, secret_enc=encrypt_json({"secret": secret}),
        events=payload.events, enabled=payload.enabled,
    )
    ctx.db.add(webhook)
    ctx.db.flush()
    record_audit(ctx.db, action="webhook.created", entity_type="webhook", entity_id=webhook.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return WebhookOut(
        id=webhook.id, url=webhook.url, events=webhook.events, enabled=webhook.enabled,
        failure_count=0, last_status=None, last_delivery_at=None, secret=secret,
    )


@router.delete("/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(webhook_id: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    webhook = ctx.db.get(Webhook, webhook_id)
    if webhook is None or webhook.organization_id != ctx.org_id:
        raise not_found("Webhook")
    ctx.db.delete(webhook)
    record_audit(ctx.db, action="webhook.deleted", entity_type="webhook", entity_id=webhook.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()


@router.post("/webhooks/{webhook_id}/test", response_model=WebhookTestOut)
def test_webhook(webhook_id: str, request: Request, ctx: OrgContext = Depends(require("integrations:manage"))):
    webhook = ctx.db.get(Webhook, webhook_id)
    if webhook is None or webhook.organization_id != ctx.org_id:
        raise not_found("Webhook")
    from app.services.notifications import dispatch_webhooks

    dispatch_webhooks(ctx.db, organization_id=ctx.org_id, event="webhook.test", payload={
        "event": "webhook.test", "organization_id": ctx.org_id, "message": "VulnX webhook test delivery",
    })
    delivery = ctx.db.execute(
        select(WebhookDelivery).where(WebhookDelivery.webhook_id == webhook.id).order_by(WebhookDelivery.created_at.desc()).limit(1)
    ).scalar_one_or_none()
    record_audit(ctx.db, action="webhook.tested", entity_type="webhook", entity_id=webhook.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return WebhookTestOut(
        delivered=bool(delivery and delivery.status_code and 200 <= delivery.status_code < 300),
        status_code=delivery.status_code if delivery else None,
        error=delivery.error if delivery else "No delivery recorded",
    )


@router.get("/webhooks/{webhook_id}/deliveries")
def webhook_deliveries(webhook_id: str, ctx: OrgContext = Depends(require("integrations:read"))):
    webhook = ctx.db.get(Webhook, webhook_id)
    if webhook is None or webhook.organization_id != ctx.org_id:
        raise not_found("Webhook")
    rows = ctx.db.execute(
        select(WebhookDelivery).where(WebhookDelivery.webhook_id == webhook.id)
        .order_by(WebhookDelivery.created_at.desc()).limit(50)
    ).scalars().all()
    return [
        {"id": r.id, "event": r.event, "status_code": r.status_code, "error": r.error, "created_at": r.created_at}
        for r in rows
    ]
