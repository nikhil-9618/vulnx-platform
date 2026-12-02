"""HTTP middleware: request ids, security headers, CSRF origin checks."""
from __future__ import annotations

import logging
import time
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.core.config import settings

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
logger = logging.getLogger("vulnx.security")


def _normalise_host(value: str) -> str:
    """Lower-case a host and drop a default HTTP(S) port so proxy headers compare equal."""
    host = value.strip().lower().rstrip(".")
    if not host:
        return ""
    base, _, port = host.rpartition(":")
    if base and port.isdigit() and port in {"80", "443"}:
        host = base
    return host


def _allowed_origins() -> set[str]:
    return set(settings.cors_origins) | {settings.frontend_url, settings.public_url}


class SecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # noqa: ANN001
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        request.state.request_id = request_id
        started = time.perf_counter()

        origin = request.headers.get("origin")
        if request.method not in SAFE_METHODS and origin and request.url.path.startswith(settings.api_prefix):
            # Same-origin requests are allowed, including behind a same-origin reverse
            # proxy that preserves the public host only in X-Forwarded-Host. Cross-site
            # origins still need an explicit allowlist entry.
            origin_host = _normalise_host(origin.split("://", 1)[-1])
            forwarded = request.headers.get("x-forwarded-host", "")
            candidates = {
                _normalise_host(request.headers.get("host", "")),
                *(_normalise_host(part) for part in forwarded.split(",") if part.strip()),
            }
            # Some reverse proxies (including the managed preview edge) rewrite Host to an
            # internal address, losing the public hostname entirely. Fetch Metadata is set
            # by the browser and cannot be attached by a cross-site form or image, so a
            # same-origin assertion is accepted alongside the host comparison.
            fetch_site = request.headers.get("sec-fetch-site", "")
            same_origin_browser = fetch_site in {"same-origin", "none"}
            if origin not in _allowed_origins() and origin_host not in candidates and not same_origin_browser:
                logger.warning(
                    "origin_rejected request_id=%s origin=%s fetch_site=%s",
                    request_id, origin, fetch_site or "-",
                )
                return JSONResponse(
                    status_code=403,
                    content={"error": {"code": "origin_rejected", "message": "Request origin is not allowed", "request_id": request_id}},
                )

        content_length = request.headers.get("content-length")
        if content_length and request.url.path.endswith(("/evidence",)) and int(content_length) > 250_000:
            return JSONResponse(status_code=413, content={"error": {"code": "payload_too_large", "message": "Evidence payload exceeds 200 KB"}})

        response: Response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        response.headers["Cache-Control"] = "no-store"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        response.headers["X-Response-Time-Ms"] = f"{(time.perf_counter() - started) * 1000:.1f}"
        return response
