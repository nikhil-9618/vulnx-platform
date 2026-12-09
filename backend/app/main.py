"""VulnX API entrypoint."""
from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from sqlalchemy import text

from app.api.v1 import (
    admin,
    ai,
    analytics,
    assessments,
    assets,
    audit,
    auth,
    authorizations,
    billing,
    findings,
    graph,
    github,
    integrations,
    intelligence,
    notifications,
    organizations,
    projects,
    reports,
    scanners,
    users,
)
from app.core.config import settings
from app.core.db import Base, SessionLocal, engine
from app.core.errors import install_error_handlers
from app.core.middleware import SecurityMiddleware
from app.services import monitoring
from app.seed import seed_reference_data
from app.services.queue import shutdown as shutdown_scanners
from app.services.scanners.registry import engine_catalog

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
monitoring.init()
logger = logging.getLogger("vulnx")

REQUESTS = Counter("vulnx_http_requests_total", "HTTP requests", ["method", "status"])
LATENCY = Histogram("vulnx_http_request_seconds", "HTTP request latency", ["method"])


@asynccontextmanager
async def lifespan(app: FastAPI):  # noqa: ARG001
    if settings.auto_create_tables and not settings.is_production:
        Base.metadata.create_all(bind=engine)
        logger.info("database schema ensured (development profile)")
    from app.services.integrations import startup_report

    logger.info("integration configuration", extra=startup_report())
    with SessionLocal() as db:
        seed_reference_data(db)
    logger.info("VulnX API ready", extra={"env": settings.environment, "queue": settings.queue_mode})
    yield
    shutdown_scanners()


app = FastAPI(
    title="VulnX API",
    version=settings.version,
    description=(
        "AI-powered application security testing platform. All tenants are isolated; organization access is "
        "verified on every request. Active testing requires a verified asset and a second-party approved scope."
    ),
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Organization-Id", "X-Request-Id"],
    expose_headers=["X-Request-Id", "X-Response-Time-Ms"],
)
app.add_middleware(GZipMiddleware, minimum_size=1024)
# Production pins the public hostnames. Development also accepts the loopback address
# that a same-origin dev/preview proxy uses after the edge rewrites Host.
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=settings.trusted_hosts if settings.is_production else ["*"],
)
app.add_middleware(SecurityMiddleware)
install_error_handlers(app)


@app.middleware("http")
async def metrics_middleware(request: Request, call_next):  # noqa: ANN001
    started = time.perf_counter()
    response = await call_next(request)
    REQUESTS.labels(method=request.method, status=str(response.status_code)).inc()
    LATENCY.labels(method=request.method).observe(time.perf_counter() - started)
    return response


for router in (
    auth.router,
    users.router,
    organizations.router,
    projects.router,
    assets.router,
    authorizations.router,
    assessments.router,
    findings.router,
    ai.router,
    reports.router,
    notifications.router,
    integrations.router,
    billing.router,
    audit.router,
    analytics.router,
    graph.router,
    admin.router,
    github.router,
    intelligence.router,
    scanners.router,
):
    app.include_router(router, prefix=settings.api_prefix)


@app.get("/healthz", tags=["system"])
def healthz():
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:  # noqa: BLE001
        database = "unavailable"
    return {"status": "ok" if database == "ok" else "degraded", "database": database, "version": settings.version}


@app.get("/readyz", tags=["system"])
def readyz():
    return healthz()


@app.get("/metrics", tags=["system"])
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get(f"{settings.api_prefix}/meta", tags=["system"])
def meta():
    from app.core.db import SessionLocal as Session

    with Session() as db:
        from app.services.ai.provider import effective_config

        ai_config = effective_config(db)
    return {
        "name": settings.app_name,
        "version": settings.version,
        "environment": settings.environment,
        "tagline": "Find vulnerabilities. Understand risks. Fix them before attackers do.",
        "engines": engine_catalog(),
        "capabilities": {
            "ai_provider": ai_config.provider,
            "ai_configured": ai_config.available,
            "ai_fallback": True,
            "billing_provider": settings.payment_provider,
            "queue_mode": settings.queue_mode,
            "realtime_transport": "sse",
        },
        "scanner_policy": {
            "active_testing_requires": ["verified_asset", "approved_authorization", "explicit_scope"],
            "private_targets_blocked": not settings.allow_private_targets,
            "allowed_ports": settings.scanner_allowed_ports,
        },
        "disclaimer": (
            "A completed assessment does not guarantee an application is secure. VulnX contextual priority "
            "scores are not CVSS scores."
        ),
    }
