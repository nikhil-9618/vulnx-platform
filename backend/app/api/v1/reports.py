"""Report generation and download."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import func, select

from app.core.deps import OrgContext, require
from app.core.errors import not_found
from app.models import Assessment, Report
from app.schemas import Page, ReportCreate, ReportOut
from app.services.access import can_view_project
from app.services.audit import record_audit
from app.services.reports import generate_report, report_path

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("", response_model=Page[ReportOut])
def list_reports(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=100),
    assessment_id: str | None = None,
    ctx: OrgContext = Depends(require("reports:read")),
):
    stmt = select(Report).where(Report.organization_id == ctx.org_id)
    if assessment_id:
        stmt = stmt.where(Report.assessment_id == assessment_id)
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = ctx.db.execute(stmt.order_by(Report.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    return Page(
        items=[ReportOut.model_validate(row) for row in rows],
        total=int(total), page=page, size=size,
    )


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report(payload: ReportCreate, request: Request, ctx: OrgContext = Depends(require("reports:generate"))):
    assessment = ctx.db.get(Assessment, payload.assessment_id)
    if assessment is None or assessment.organization_id != ctx.org_id:
        raise not_found("Assessment")
    if not can_view_project(ctx.db, ctx, assessment.project_id):
        raise not_found("Assessment")
    report = generate_report(
        ctx.db, organization_id=ctx.org_id, assessment_id=payload.assessment_id, fmt=payload.format, user=ctx.user
    )
    record_audit(ctx.db, action="report.generated", entity_type="report", entity_id=report.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"assessment_id": payload.assessment_id, "format": payload.format, "state": report.state})
    ctx.db.commit()
    return ReportOut.model_validate(report)


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: str, ctx: OrgContext = Depends(require("reports:read"))):
    report = ctx.db.get(Report, report_id)
    if report is None or report.organization_id != ctx.org_id:
        raise not_found("Report")
    if not can_view_project(ctx.db, ctx, report.project_id):
        raise not_found("Report")
    return ReportOut.model_validate(report)


@router.get("/{report_id}/download")
def download_report(report_id: str, request: Request, ctx: OrgContext = Depends(require("reports:read"))):
    report = ctx.db.get(Report, report_id)
    if report is None or report.organization_id != ctx.org_id:
        raise not_found("Report")
    if not can_view_project(ctx.db, ctx, report.project_id):
        raise not_found("Report")
    if report.state != "ready":
        raise not_found("Report file")
    path = report_path(report)
    record_audit(ctx.db, action="report.downloaded", entity_type="report", entity_id=report.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    media = {"pdf": "application/pdf", "csv": "text/csv", "json": "application/json"}[report.format]
    return FileResponse(path, media_type=media, filename=report.filename)
