"""Vulnerability intelligence endpoints (OSV, NVD, KEV, EPSS, GHSA, CIRCL)."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Query, Request

from app.core.deps import OrgContext, require
from app.core.errors import bad_request
from app.core.ratelimit import check_rate_limit
from app.schemas import DependencyLookupIn
from app.services.intelligence import service

router = APIRouter(prefix="/intelligence", tags=["intelligence"])

CVE_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})$", re.IGNORECASE)


@router.post("/dependencies")
async def lookup_dependencies(payload: DependencyLookupIn, request: Request, ctx: OrgContext = Depends(require("assessments:read"))):
    await check_rate_limit("intel-dependencies", ctx.user.id, 60, 3600)
    packages = [package.model_dump() for package in payload.packages]
    result = service.dependency_lookup(ctx.db, ctx.org_id, packages)
    result["vulnerabilities"] = service.explain_priority(result["vulnerabilities"])
    return result


@router.get("/cve/{cve_id}")
async def lookup_cve(cve_id: str, request: Request, ctx: OrgContext = Depends(require("findings:read"))):
    if not CVE_RE.match(cve_id.strip()):
        raise bad_request("Provide a CVE (CVE-YYYY-NNNN) or GHSA identifier", code="invalid_identifier")
    await check_rate_limit("intel-cve", ctx.user.id, 120, 3600)
    result = service.cve_lookup(ctx.db, ctx.org_id, cve_id)
    result["vulnerabilities"] = service.explain_priority(result["vulnerabilities"])
    return result


@router.get("/health")
def intelligence_health(ctx: OrgContext = Depends(require("integrations:read"))):
    return service.health(ctx.db, ctx.org_id)


@router.get("/advisory")
async def advisory_search(
    cve_id: str = Query(min_length=3, max_length=60),
    ctx: OrgContext = Depends(require("findings:read")),
):
    """Alias kept for clients that prefer a query parameter over a path segment."""
    if not CVE_RE.match(cve_id.strip()):
        raise bad_request("Provide a CVE or GHSA identifier", code="invalid_identifier")
    result = service.cve_lookup(ctx.db, ctx.org_id, cve_id)
    result["vulnerabilities"] = service.explain_priority(result["vulnerabilities"])
    return result
