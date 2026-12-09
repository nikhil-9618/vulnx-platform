"""Scanner availability for the dashboard and operators."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.core.deps import OrgContext, require
from app.services.scanners.registry import engine_catalog, scanner_health

router = APIRouter(prefix="/scanners", tags=["scanners"])


@router.get("/health")
def health(ctx: OrgContext = Depends(require("integrations:read"))):
    scanners = scanner_health()
    return {
        "scanners": scanners,
        "engines": engine_catalog(),
        "available": sum(1 for row in scanners if row.get("available")),
        "total": len(scanners),
    }
