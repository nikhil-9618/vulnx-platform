"""Sentry error monitoring (optional).

Initialization is skipped when no DSN is configured or the SDK is unavailable, so
the platform runs without the integration. Before an event leaves the process,
credential-like keys are removed and known secret patterns are redacted.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from app.core.config import settings

logger = logging.getLogger("vulnx.monitoring")

SENSITIVE_KEYS = {
    "password", "passwd", "secret", "api_key", "apikey", "authorization", "cookie",
    "access_token", "refresh_token", "token", "client_secret", "webhook_secret",
    "private_key", "session", "set-cookie", "x-api-key",
}
REDACT_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r"(?i)(re_|gsk_|AIza|ghp_|ghs_)[A-Za-z0-9_\-]{8,}"),
    re.compile(r"(?i)(apikey|api_key|token|secret|password)=([^&\s]+)"),
]
_initialized = {"enabled": False}


def scrub_text(value: str) -> str:
    cleaned = value
    for pattern in REDACT_PATTERNS:
        cleaned = pattern.sub("[redacted]", cleaned)
    return cleaned[:8000]


def scrub_payload(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        return {
            key: ("[redacted]" if str(key).lower() in SENSITIVE_KEYS else scrub_payload(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [scrub_payload(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return scrub_text(value)
    return value


def scrub_event(event: dict, _hint: dict | None = None) -> dict | None:
    """Sentry before_send hook: remove credentials and request bodies."""
    request = event.get("request")
    if isinstance(request, dict):
        request.pop("data", None)
        request.pop("cookies", None)
        headers = request.get("headers")
        if isinstance(headers, dict):
            request["headers"] = {
                key: ("[redacted]" if str(key).lower() in SENSITIVE_KEYS else value)
                for key, value in headers.items()
            }
    if "extra" in event:
        event["extra"] = scrub_payload(event["extra"])
    if "contexts" in event:
        event["contexts"] = scrub_payload(event["contexts"])
    if event.get("message"):
        event["message"] = scrub_text(str(event["message"]))
    return event


def init() -> bool:
    if _initialized["enabled"]:
        return True
    if not settings.sentry_dsn:
        return False
    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration
    except ImportError:  # pragma: no cover - SDK is optional
        logger.info("sentry-sdk is not installed; monitoring disabled")
        return False
    sentry_sdk.init(
        dsn=settings.sentry_dsn,
        environment=settings.sentry_environment or settings.environment,
        traces_sample_rate=max(0.0, min(1.0, settings.sentry_traces_sample_rate)),
        send_default_pii=False,
        before_send=scrub_event,
        integrations=[FastApiIntegration(), SqlalchemyIntegration()],
    )
    _initialized["enabled"] = True
    logger.info("Sentry monitoring enabled", extra={"environment": settings.sentry_environment or settings.environment})
    return True


def capture_exception(exc: BaseException, *, context: dict | None = None) -> None:
    if not _initialized["enabled"]:
        return
    try:
        import sentry_sdk

        with sentry_sdk.push_scope() as scope:
            for key, value in (context or {}).items():
                scope.set_extra(key, scrub_payload(value))
            sentry_sdk.capture_exception(exc)
    except Exception:  # noqa: BLE001 - monitoring must never raise
        return


def status() -> dict:
    return {
        "configured": bool(settings.sentry_dsn),
        "enabled": _initialized["enabled"],
        "environment": settings.sentry_environment or settings.environment,
        "traces_sample_rate": settings.sentry_traces_sample_rate,
    }
