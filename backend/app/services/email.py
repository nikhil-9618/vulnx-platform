"""Email delivery adapter: Resend, then SMTP, then a local outbox.

Rules:
* Sending happens on the server only; no key ever reaches the browser.
* Recipients are validated before any transport is used.
* A dedupe key makes repeated notifications idempotent.
* Delivery is logged in ``email_deliveries`` when a session is supplied.
* Failures fall back to the outbox so development flows still work and nothing
  raises into a request handler.
"""
from __future__ import annotations

import hashlib
import json
import logging
import smtplib
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import EmailDelivery
from app.services.integrations import http

logger = logging.getLogger("vulnx.email")
OUTBOX = settings.storage_path / "outbox.jsonl"


def _write_outbox(to: str, subject: str, body: str) -> None:
    OUTBOX.parent.mkdir(parents=True, exist_ok=True)
    with OUTBOX.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"to": to, "subject": subject, "body": body}) + "\n")


def valid_recipient(address: str) -> str | None:
    """Return a normalized address or None. Rejects header injection attempts."""
    if not address or "\n" in address or "\r" in address:
        return None
    _, parsed = parseaddr(address)
    try:
        return validate_email(parsed or address, check_deliverability=False).normalized
    except EmailNotValidError:
        return None


def _resend_key(db: Session | None, organization_id: str | None) -> tuple[str, str]:
    if db is not None and organization_id:
        from app.services.integrations import credentials

        try:
            resolved = credentials.resolve(db, organization_id, "resend")
            if resolved.get("api_key"):
                return resolved.get("api_key"), resolved.get("from_email") or settings.resend_from
        except Exception:  # noqa: BLE001 - missing row is normal
            pass
    return settings.resend_api_key, settings.resend_from


def _send_via_resend(api_key: str, from_email: str, to: str, subject: str, body: str, html: str | None) -> tuple[bool, str]:
    payload = {"from": from_email, "to": [to], "subject": subject, "text": body}
    if html:
        payload["html"] = html
    result = http.request(
        "POST", f"{settings.resend_api_url.rstrip('/')}/emails",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json=payload, timeout=12, retries=0,
    )
    if result.ok:
        return True, "sent"
    detail = result.error or f"HTTP {result.status_code}"
    if result.status_code == 429:
        detail = "rate_limited"
    return False, detail


def _send_via_smtp(to: str, subject: str, body: str, html: str | None) -> tuple[bool, str]:
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            smtp.starttls()
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password)
            smtp.send_message(message)
        return True, "sent"
    except Exception as exc:  # pragma: no cover - network dependent
        logger.exception("SMTP delivery failed")
        return False, f"{type(exc).__name__}"


def _record(
    db: Session | None,
    *,
    organization_id: str | None,
    to: str,
    template: str,
    subject: str,
    provider: str,
    status: str,
    detail: str | None,
    dedupe_key: str,
) -> None:
    if db is None:
        return
    existing = db.execute(select(EmailDelivery).where(EmailDelivery.dedupe_key == dedupe_key)).scalar_one_or_none()
    if existing is not None:
        existing.status = status
        existing.detail = (detail or "")[:1000]
        db.flush()
        return
    db.add(
        EmailDelivery(
            organization_id=organization_id,
            to_email=to,
            template=template,
            subject=subject[:200],
            provider=provider,
            status=status,
            detail=(detail or "")[:1000] if detail else None,
            dedupe_key=dedupe_key,
        )
    )
    try:
        db.flush()
    except IntegrityError:  # pragma: no cover - concurrent duplicate
        db.rollback()


def send_email(
    to: str,
    subject: str,
    body: str,
    *,
    html: str | None = None,
    template: str = "generic",
    organization_id: str | None = None,
    dedupe_key: str | None = None,
    db: Session | None = None,
) -> bool:
    recipient = valid_recipient(to)
    if recipient is None:
        logger.warning("rejected invalid recipient address")
        return False
    key = dedupe_key or hashlib.sha256(f"{recipient}:{subject}:{body}".encode()).hexdigest()
    if db is not None:
        duplicate = db.execute(
            select(EmailDelivery).where(
                EmailDelivery.dedupe_key == key, EmailDelivery.status.in_(["sent", "queued"])
            )
        ).scalar_one_or_none()
        if duplicate is not None:
            logger.info("duplicate email suppressed", extra={"template": template})
            return False

    api_key, from_email = _resend_key(db, organization_id)
    ok, detail, provider = False, "unconfigured", "outbox"
    if api_key:
        provider = "resend"
        ok, detail = _send_via_resend(api_key, from_email, recipient, subject, body, html)
    elif settings.smtp_host:
        provider = "smtp"
        ok, detail = _send_via_smtp(recipient, subject, body, html)
        if not ok:
            _write_outbox(recipient, subject, body)
    if not api_key and provider == "outbox":
        _write_outbox(recipient, subject, body)
        detail = "outbox"

    _record(
        db,
        organization_id=organization_id,
        to=recipient,
        template=template,
        subject=subject,
        provider=provider,
        status="sent" if ok else ("queued" if provider == "outbox" else "failed"),
        detail=detail,
        dedupe_key=key,
    )
    logger.info("email dispatch", extra={"template": template, "provider": provider, "ok": ok})
    return ok


def read_outbox(limit: int = 20) -> list[dict]:
    if not OUTBOX.exists():
        return []
    lines = Path(OUTBOX).read_text(encoding="utf-8").strip().splitlines()
    return [json.loads(line) for line in lines[-limit:]]


def recent_deliveries(db: Session, organization_id: str, limit: int = 20) -> list[dict]:
    rows = db.execute(
        select(EmailDelivery)
        .where(EmailDelivery.organization_id == organization_id)
        .order_by(EmailDelivery.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "id": row.id,
            "to": row.to_email,
            "template": row.template,
            "subject": row.subject,
            "provider": row.provider,
            "status": row.status,
            "detail": row.detail,
            "created_at": row.created_at,
        }
        for row in rows
    ]
