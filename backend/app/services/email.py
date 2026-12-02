"""Email delivery adapter.

SMTP when configured; otherwise messages are written to a local outbox file so
development flows (verification, password reset, invites) remain testable.
"""
from __future__ import annotations

import json
import logging
import smtplib
from email.message import EmailMessage
from pathlib import Path

from app.core.config import settings

logger = logging.getLogger("vulnx.email")
OUTBOX = settings.storage_path / "outbox.jsonl"


def _write_outbox(to: str, subject: str, body: str) -> None:
    OUTBOX.parent.mkdir(parents=True, exist_ok=True)
    with OUTBOX.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"to": to, "subject": subject, "body": body}) + "\n")


def send_email(to: str, subject: str, body: str, *, html: str | None = None) -> bool:
    if not settings.smtp_host:
        _write_outbox(to, subject, body)
        logger.info("email queued to outbox", extra={"to": to, "subject": subject})
        return False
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
        return True
    except Exception:  # pragma: no cover - network dependent
        logger.exception("SMTP delivery failed")
        _write_outbox(to, subject, body)
        return False


def read_outbox(limit: int = 20) -> list[dict]:
    if not OUTBOX.exists():
        return []
    lines = Path(OUTBOX).read_text(encoding="utf-8").strip().splitlines()
    return [json.loads(line) for line in lines[-limit:]]
