"""Notification fan-out: in-app, email, push and signed webhooks.

Webhook deliveries are signed with HMAC-SHA256 over the exact request body using
a per-endpoint secret (stored encrypted), and target URLs are validated to avoid
SSRF against internal networks.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.constants import SEVERITY_ORDER, Severity
from app.core.crypto import decrypt_str, encrypt_json
from app.models import (
    Notification,
    NotificationPreference,
    OrganizationMember,
    User,
    Webhook,
    WebhookDelivery,
)
from app.services import email_templates
from app.services.email import send_email

logger = logging.getLogger("vulnx.notifications")


def _pref_allows(pref: NotificationPreference | None, severity: str, event: str) -> bool:
    if pref is None:
        return True
    if SEVERITY_ORDER.get(Severity(severity), 4) > SEVERITY_ORDER.get(Severity(pref.min_severity), 2):
        return False
    if pref.event_types and event not in pref.event_types and "*" not in pref.event_types:
        return False
    return True


def notify(
    db: Session,
    *,
    organization_id: str,
    user_ids: list[str],
    event: str,
    title: str,
    body: str,
    link: str | None = None,
    severity: str = Severity.INFO,
    email: bool = True,
) -> list[Notification]:
    created: list[Notification] = []
    users = db.execute(select(User).where(User.id.in_(user_ids))).scalars().all()
    prefs = {
        p.user_id: p
        for p in db.execute(
            select(NotificationPreference).where(
                NotificationPreference.organization_id == organization_id,
                NotificationPreference.user_id.in_(user_ids),
            )
        )
        .scalars()
        .all()
    }
    for user in users:
        pref = prefs.get(user.id)
        if not _pref_allows(pref, severity, event):
            continue
        if pref is not None and not pref.in_app:
            continue
        notification = Notification(
            user_id=user.id,
            organization_id=organization_id,
            type=event,
            severity=str(severity),
            title=title[:200],
            body=body,
            link=link,
            email_state="pending" if email and (pref is None or pref.email) else "skipped",
        )
        db.add(notification)
        created.append(notification)
        if notification.email_state == "pending":
            try:
                template = "critical_finding" if str(severity).lower() == "critical" else "notification"
                rendered = email_templates.notification(user.full_name or "there", title, body, link)
                if template == "critical_finding":
                    rendered = email_templates.critical_finding(
                        user.full_name or "there", title, "an asset", "critical", link or ""
                    )
                send_email(
                    user.email,
                    rendered.subject,
                    rendered.text,
                    html=rendered.html,
                    template=template,
                    organization_id=organization_id,
                    dedupe_key=f"notification:{notification.id}",
                    db=db,
                )
                notification.email_state = "sent"
            except Exception:  # pragma: no cover - adapter failures never break requests
                notification.email_state = "failed"
    db.flush()
    dispatch_webhooks(db, organization_id=organization_id, event=event, payload={
        "event": event,
        "severity": str(severity),
        "title": title,
        "body": body,
        "link": link,
        "organization_id": organization_id,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    })
    return created


def notify_admins(db: Session, organization_id: str, **kwargs) -> list[Notification]:
    admin_ids = (
        db.execute(
            select(OrganizationMember.user_id).where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.role.in_(["owner", "security_admin"]),
            )
        )
        .scalars()
        .all()
    )
    if not admin_ids:
        return []
    return notify(db, organization_id=organization_id, user_ids=list(admin_ids), **kwargs)


def _sign(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def dispatch_webhooks(db: Session, *, organization_id: str, event: str, payload: dict) -> None:
    hooks = (
        db.execute(
            select(Webhook).where(Webhook.organization_id == organization_id, Webhook.enabled.is_(True))
        )
        .scalars()
        .all()
    )
    if not hooks:
        return
    from app.services.net_guard import UnsafeTarget, validate_public_https_url

    body = json.dumps(payload, separators=(",", ":"), default=str).encode()
    for hook in hooks:
        if hook.events and event not in hook.events and "*" not in hook.events:
            continue
        status_code: int | None = None
        error: str | None = None
        try:
            validate_public_https_url(hook.url)
            secret = decrypt_str(hook.secret_enc)
            with httpx.Client(timeout=5, follow_redirects=False) as client:
                response = client.post(
                    hook.url,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-VulnX-Event": event,
                        "X-VulnX-Signature": f"sha256={_sign(secret, body)}",
                        "User-Agent": "VulnX-Webhooks/1.0",
                    },
                )
            status_code = response.status_code
            delivered = 200 <= response.status_code < 300
            hook.last_status = f"http_{response.status_code}"
            hook.failure_count = 0 if delivered else hook.failure_count + 1
        except UnsafeTarget as exc:
            error = f"blocked_target: {exc}"
            hook.last_status = "blocked"
            hook.failure_count += 1
        except Exception as exc:  # pragma: no cover - network dependent
            error = type(exc).__name__
            hook.last_status = "error"
            hook.failure_count += 1
        hook.last_delivery_at = datetime.now(timezone.utc)
        db.add(
            WebhookDelivery(
                webhook_id=hook.id,
                event=event,
                status_code=status_code,
                error=error,
            )
        )


def create_default_webhook_secret() -> tuple[str, str]:
    import secrets

    secret = f"whsec_{secrets.token_urlsafe(32)}"
    return secret, encrypt_json({"secret": secret})


def new_webhook_secret() -> tuple[str, str]:
    import secrets

    secret = f"whsec_{secrets.token_urlsafe(32)}"
    return secret, secret
