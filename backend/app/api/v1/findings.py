"""Unified vulnerability management: triage, evidence, comments, remediation, retest."""
from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import case, func, or_, select

from app.core.constants import (
    OPEN_STATES,
    RESOLVED_STATES,
    AssessmentState,
    FindingStatus,
    Severity,
)
from app.core.db import utcnow
from app.core.deps import OrgContext, require
from app.core.errors import ApiError, bad_request, conflict, not_found
from app.models import (
    Asset,
    Assessment,
    Comment,
    Evidence,
    Finding,
    FindingEvent,
    OrganizationMember,
    Project,
    Remediation,
    RiskAssessment,
    ScanJob,
    User,
)
from app.schemas import (
    CommentIn,
    CommentOut,
    EvidenceIn,
    EvidenceOut,
    FindingEventOut,
    FindingOut,
    FindingUpdate,
    Page,
    RemediationDecisionIn,
    RemediationGenerateIn,
    RemediationOut,
    RiskOut,
)
from app.services import authorizations as authz_service
from app.services.access import can_view_project
from app.services.ai import remediation as remediation_service
from app.services.audit import record_audit
from app.services.findings import recalculate_risk
from app.services.notifications import notify
from app.services.quotas import check_scan_quota, record_assessment_usage
from app.services.queue import enqueue_assessment
from app.services.sanitize import clean_scanner_output, scrub_secrets

router = APIRouter(prefix="/findings", tags=["findings"])

PROFILE_BY_ENGINE = {
    "http_passive": "passive",
    "zap": "baseline",
    "openapi": "api_security",
    "semgrep": "sast",
    "osv": "sca",
    "trivy": "container",
    "mobsf": "mobile_static",
}


def _get_finding(ctx: OrgContext, finding_id: str) -> Finding:
    finding = ctx.db.get(Finding, finding_id)
    if finding is None or finding.organization_id != ctx.org_id:
        raise not_found("Finding")
    if not can_view_project(ctx.db, ctx, finding.project_id):
        raise not_found("Finding")
    return finding


def _serialize(db, finding: Finding, names: dict) -> FindingOut:
    return FindingOut(
        id=finding.id,
        title=finding.title,
        description=finding.description,
        category=finding.category,
        engine=finding.engine,
        severity=finding.severity,
        original_severity=finding.original_severity,
        confidence=finding.confidence,
        cwe_id=finding.cwe_id,
        owasp_category=finding.owasp_category,
        cvss_score=finding.cvss_score,
        cvss_vector=finding.cvss_vector,
        location=finding.location,
        line_start=finding.line_start,
        line_end=finding.line_end,
        parameter=finding.parameter,
        evidence_summary=finding.evidence_summary,
        remediation_hint=finding.remediation_hint,
        status=finding.status,
        risk_score=finding.risk_score,
        risk_priority=finding.risk_priority,
        risk_explanation=finding.risk_explanation,
        assigned_to=finding.assigned_to,
        assignee_name=names.get(f"user:{finding.assigned_to}"),
        due_date=finding.due_date,
        first_seen_at=finding.first_seen_at,
        last_seen_at=finding.last_seen_at,
        resolved_at=finding.resolved_at,
        created_at=finding.created_at,
        asset_id=finding.asset_id,
        asset_name=names.get(finding.asset_id),
        asset_type=names.get(f"type:{finding.asset_id}"),
        project_id=finding.project_id,
        project_name=names.get(f"project:{finding.project_id}"),
        assessment_id=finding.assessment_id,
        metadata=finding.metadata_json or {},
    )


def _names(db, org_id: str) -> dict:
    names = dict(db.execute(select(Asset.id, Asset.name).where(Asset.organization_id == org_id)).all())
    names.update({f"type:{aid}": atype for aid, atype in db.execute(select(Asset.id, Asset.type).where(Asset.organization_id == org_id)).all()})
    names.update({f"project:{pid}": name for pid, name in db.execute(select(Project.id, Project.name).where(Project.organization_id == org_id)).all()})
    names.update({f"user:{uid}": full_name for uid, full_name in db.execute(
        select(User.id, User.full_name).join(OrganizationMember, OrganizationMember.user_id == User.id).where(
            OrganizationMember.organization_id == org_id
        )
    ).all()})
    return names


def _base_query(ctx: OrgContext):
    return select(Finding).where(Finding.organization_id == ctx.org_id)


@router.get("", response_model=Page[FindingOut])
def list_findings(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=25, ge=1, le=100),
    severity: str | None = Query(default=None, max_length=60),
    status_filter: str | None = Query(default=None, alias="status", max_length=120),
    engine: str | None = None,
    category: str | None = None,
    asset_id: str | None = None,
    project_id: str | None = None,
    assessment_id: str | None = None,
    assigned_to: str | None = None,
    open_only: bool = False,
    q: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="risk", pattern="^(risk|severity|first_seen|last_seen|title)$"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    ctx: OrgContext = Depends(require("findings:read")),
):
    stmt = _base_query(ctx)
    if severity:
        stmt = stmt.where(Finding.severity.in_([s.strip() for s in severity.split(",") if s.strip()]))
    if status_filter:
        stmt = stmt.where(Finding.status.in_([s.strip() for s in status_filter.split(",") if s.strip()]))
    elif open_only:
        stmt = stmt.where(Finding.status.in_([s.value for s in OPEN_STATES]))
    if engine:
        stmt = stmt.where(Finding.engine == engine)
    if category:
        stmt = stmt.where(Finding.category == category)
    if asset_id:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if project_id:
        stmt = stmt.where(Finding.project_id == project_id)
    if assessment_id:
        stmt = stmt.where(Finding.assessment_id == assessment_id)
    if assigned_to == "me":
        stmt = stmt.where(Finding.assigned_to == ctx.user.id)
    elif assigned_to:
        stmt = stmt.where(Finding.assigned_to == assigned_to)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(Finding.title.ilike(like), Finding.location.ilike(like), Finding.cwe_id.ilike(like)))
    if ctx.role == "developer":
        from app.services.access import visible_project_ids

        ids = visible_project_ids(ctx) or []
        stmt = stmt.where(or_(Finding.project_id.in_(ids), Finding.project_id.is_(None)))
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()

    severity_rank = case(
        (Finding.severity == Severity.CRITICAL.value, 0),
        (Finding.severity == Severity.HIGH.value, 1),
        (Finding.severity == Severity.MEDIUM.value, 2),
        (Finding.severity == Severity.LOW.value, 3),
        else_=4,
    )
    sort_column = {
        "risk": Finding.risk_score,
        "severity": severity_rank,
        "first_seen": Finding.first_seen_at,
        "last_seen": Finding.last_seen_at,
        "title": Finding.title,
    }[sort]
    stmt = stmt.order_by(sort_column.asc() if order == "asc" else sort_column.desc())
    rows = ctx.db.execute(stmt.offset((page - 1) * size).limit(size)).scalars().all()
    names = _names(ctx.db, ctx.org_id)
    return Page(items=[_serialize(ctx.db, row, names) for row in rows], total=int(total), page=page, size=size)


@router.get("/stats")
def finding_stats(ctx: OrgContext = Depends(require("findings:read"))):
    base = select(Finding.organization_id).where(Finding.organization_id == ctx.org_id).subquery()
    by_severity = {s.value: 0 for s in Severity}
    for severity, count in ctx.db.execute(
        select(Finding.severity, func.count(Finding.id)).where(Finding.organization_id == ctx.org_id).group_by(Finding.severity)
    ).all():
        by_severity[severity] = int(count)
    by_status = {}
    for state, count in ctx.db.execute(
        select(Finding.status, func.count(Finding.id)).where(Finding.organization_id == ctx.org_id).group_by(Finding.status)
    ).all():
        by_status[state] = int(count)
    by_category = [
        {"category": category, "count": int(count)}
        for category, count in ctx.db.execute(
            select(Finding.category, func.count(Finding.id)).where(Finding.organization_id == ctx.org_id)
            .group_by(Finding.category).order_by(func.count(Finding.id).desc()).limit(12)
        ).all()
    ]
    by_engine = [
        {"engine": engine, "count": int(count)}
        for engine, count in ctx.db.execute(
            select(Finding.engine, func.count(Finding.id)).where(Finding.organization_id == ctx.org_id).group_by(Finding.engine)
        ).all()
    ]
    open_total = ctx.db.execute(
        select(func.count(Finding.id)).where(
            Finding.organization_id == ctx.org_id, Finding.status.in_([s.value for s in OPEN_STATES])
        )
    ).scalar_one()
    return {
        "by_severity": by_severity,
        "by_status": by_status,
        "by_category": by_category,
        "by_engine": by_engine,
        "open_total": int(open_total),
        "resolved_total": int(
            ctx.db.execute(
                select(func.count(Finding.id)).where(
                    Finding.organization_id == ctx.org_id, Finding.status.in_([s.value for s in RESOLVED_STATES])
                )
            ).scalar_one()
        ),
    }


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    finding = _get_finding(ctx, finding_id)
    return _serialize(ctx.db, finding, _names(ctx.db, ctx.org_id))


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    request: Request,
    ctx: OrgContext = Depends(require("findings:triage")),
):
    finding = _get_finding(ctx, finding_id)
    changes: list[tuple[str, str | None, str | None]] = []
    if payload.status is not None and payload.status.value != finding.status:
        if payload.status in {FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK} and not (payload.note and len(payload.note) >= 10):
            raise bad_request("A justification note (10+ characters) is required for this status", code="note_required")
        previous = finding.status
        finding.status = payload.status.value
        if payload.status in {FindingStatus.FIXED, FindingStatus.RESOLVED}:
            finding.resolved_at = utcnow()
        elif payload.status in OPEN_STATES:
            finding.resolved_at = None
        changes.append(("status_changed", previous, finding.status))
    if payload.severity is not None and payload.severity.value != finding.severity:
        changes.append(("severity_changed", finding.severity, payload.severity.value))
        finding.severity = payload.severity.value
        recalculate_risk(ctx.db, finding)
    if payload.assigned_to is not None and payload.assigned_to != finding.assigned_to:
        if payload.assigned_to:
            member = ctx.db.execute(
                select(OrganizationMember).where(
                    OrganizationMember.organization_id == ctx.org_id,
                    OrganizationMember.user_id == payload.assigned_to,
                )
            ).scalar_one_or_none()
            if member is None:
                raise bad_request("Assignee must be a member of this organization", code="invalid_assignee")
        changes.append(("assignment_changed", finding.assigned_to, payload.assigned_to or None))
        finding.assigned_to = payload.assigned_to or None
        if finding.assigned_to and finding.status in {FindingStatus.NEW.value, FindingStatus.UNDER_REVIEW.value, FindingStatus.CONFIRMED.value}:
            changes.append(("status_changed", finding.status, FindingStatus.ASSIGNED.value))
            finding.status = FindingStatus.ASSIGNED.value
    if payload.due_date is not None:
        changes.append(("due_date_changed", finding.due_date.isoformat() if finding.due_date else None, payload.due_date.isoformat()))
        finding.due_date = payload.due_date
    if not changes:
        raise bad_request("No changes were supplied", code="no_changes")

    for event_type, from_value, to_value in changes:
        ctx.db.add(
            FindingEvent(
                finding_id=finding.id,
                actor_id=ctx.user.id,
                event_type=event_type,
                from_value=from_value,
                to_value=to_value,
                note=payload.note,
            )
        )
    record_audit(ctx.db, action="finding.updated", entity_type="finding", entity_id=finding.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"changes": [{"type": t, "from": f, "to": v} for t, f, v in changes]})
    if finding.assigned_to and finding.assigned_to != ctx.user.id:
        notify(
            ctx.db, organization_id=ctx.org_id, user_ids=[finding.assigned_to],
            event="finding.assigned",
            title=f"Finding assigned: {finding.title[:120]}",
            body=f"{ctx.user.full_name} updated this {finding.severity} finding. {payload.note or ''}".strip(),
            link=f"/findings/{finding.id}",
            severity=finding.severity,
        )
    ctx.db.commit()
    return _serialize(ctx.db, finding, _names(ctx.db, ctx.org_id))


@router.get("/{finding_id}/events", response_model=list[FindingEventOut])
def finding_events(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    _get_finding(ctx, finding_id)
    rows = ctx.db.execute(
        select(FindingEvent, User).outerjoin(User, User.id == FindingEvent.actor_id)
        .where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.created_at)
    ).all()
    return [
        FindingEventOut(
            id=event.id, event_type=event.event_type, actor_id=event.actor_id,
            actor_name=user.full_name if user else "VulnX",
            from_value=event.from_value, to_value=event.to_value, note=event.note,
            created_at=event.created_at,
        )
        for event, user in rows
    ]


@router.get("/{finding_id}/comments", response_model=list[CommentOut])
def list_comments(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    _get_finding(ctx, finding_id)
    rows = ctx.db.execute(
        select(Comment, User).join(User, User.id == Comment.author_id)
        .where(Comment.finding_id == finding_id).order_by(Comment.created_at)
    ).all()
    return [
        CommentOut(id=c.id, author_id=c.author_id, author_name=u.full_name, body=c.body, created_at=c.created_at)
        for c, u in rows
    ]


@router.post("/{finding_id}/comments", response_model=CommentOut, status_code=status.HTTP_201_CREATED)
def add_comment(
    finding_id: str,
    payload: CommentIn,
    request: Request,
    ctx: OrgContext = Depends(require("findings:comment")),
):
    finding = _get_finding(ctx, finding_id)
    comment = Comment(finding_id=finding.id, author_id=ctx.user.id, body=payload.body.strip())
    ctx.db.add(comment)
    ctx.db.flush()
    ctx.db.add(FindingEvent(finding_id=finding.id, actor_id=ctx.user.id, event_type="comment", note=payload.body[:500]))
    recipients = {finding.assigned_to} if finding.assigned_to else set()
    prior = ctx.db.execute(select(Comment.author_id).where(Comment.finding_id == finding.id)).scalars().all()
    recipients |= set(prior)
    recipients.discard(ctx.user.id)
    if recipients:
        notify(
            ctx.db, organization_id=ctx.org_id, user_ids=list(recipients), event="finding.comment",
            title=f"New comment on: {finding.title[:100]}",
            body=f"{ctx.user.full_name}: {payload.body[:300]}",
            link=f"/findings/{finding.id}", severity="info",
        )
    record_audit(ctx.db, action="finding.commented", entity_type="finding", entity_id=finding.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return CommentOut(id=comment.id, author_id=ctx.user.id, author_name=ctx.user.full_name, body=comment.body, created_at=comment.created_at)


@router.get("/{finding_id}/evidence", response_model=list[EvidenceOut])
def list_evidence(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    _get_finding(ctx, finding_id)
    rows = ctx.db.execute(
        select(Evidence).where(Evidence.finding_id == finding_id).order_by(Evidence.created_at)
    ).scalars().all()
    return [
        EvidenceOut(id=r.id, kind=r.kind, content=r.content, checksum=r.checksum, redacted=r.redacted, created_at=r.created_at)
        for r in rows
    ]


@router.post("/{finding_id}/evidence", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def add_evidence(
    finding_id: str,
    payload: EvidenceIn,
    request: Request,
    ctx: OrgContext = Depends(require("findings:triage")),
):
    finding = _get_finding(ctx, finding_id)
    content = clean_scanner_output(scrub_secrets(payload.content), 190_000)
    evidence = Evidence(
        finding_id=finding.id, kind=payload.kind, content=content,
        checksum=hashlib.sha256(content.encode()).hexdigest(), redacted=True, created_by=ctx.user.id,
    )
    ctx.db.add(evidence)
    ctx.db.flush()
    ctx.db.add(FindingEvent(finding_id=finding.id, actor_id=ctx.user.id, event_type="evidence_added",
                            note=f"{payload.kind} evidence appended ({len(content)} chars, secrets redacted)."))
    record_audit(ctx.db, action="finding.evidence_added", entity_type="finding", entity_id=finding.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"kind": payload.kind, "checksum": evidence.checksum})
    ctx.db.commit()
    return EvidenceOut(id=evidence.id, kind=evidence.kind, content=evidence.content, checksum=evidence.checksum,
                       redacted=evidence.redacted, created_at=evidence.created_at)


@router.get("/{finding_id}/remediation", response_model=list[RemediationOut])
def list_remediation(finding_id: str, ctx: OrgContext = Depends(require("remediation:read"))):
    _get_finding(ctx, finding_id)
    rows = ctx.db.execute(
        select(Remediation).where(Remediation.finding_id == finding_id).order_by(Remediation.created_at.desc())
    ).scalars().all()
    return [RemediationOut.model_validate(r) for r in rows]


@router.post("/{finding_id}/remediation", response_model=RemediationOut, status_code=status.HTTP_201_CREATED)
def generate_remediation(
    finding_id: str,
    payload: RemediationGenerateIn,
    request: Request,
    ctx: OrgContext = Depends(require("remediation:propose")),
):
    finding = _get_finding(ctx, finding_id)
    remediation = remediation_service.generate(
        ctx.db, finding=finding, user=ctx.user, org_id=ctx.org_id, additional_context=payload.additional_context
    )
    record_audit(ctx.db, action="remediation.generated", entity_type="remediation", entity_id=remediation.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"finding_id": finding.id, "ai_generated": remediation.ai_generated})
    ctx.db.commit()
    return RemediationOut.model_validate(remediation)


@router.post("/{finding_id}/remediation/{remediation_id}/decision", response_model=RemediationOut)
def decide_remediation(
    finding_id: str,
    remediation_id: str,
    payload: RemediationDecisionIn,
    request: Request,
    ctx: OrgContext = Depends(require("remediation:approve")),
):
    finding = _get_finding(ctx, finding_id)
    remediation = ctx.db.get(Remediation, remediation_id)
    if remediation is None or remediation.finding_id != finding.id:
        raise not_found("Remediation")
    if remediation.status != "proposed":
        raise conflict("This remediation has already been decided", code="already_decided")
    remediation_service.decide(ctx.db, remediation, approve=payload.approve, actor=ctx.user, note=payload.note)
    ctx.db.add(
        FindingEvent(
            finding_id=finding.id, actor_id=ctx.user.id, event_type="remediation_approved" if payload.approve else "remediation_rejected",
            note=payload.note or ("Remediation approved for developer application." if payload.approve else "Remediation rejected."),
        )
    )
    record_audit(ctx.db, action="remediation.approved" if payload.approve else "remediation.rejected",
                 entity_type="remediation", entity_id=remediation.id, organization_id=ctx.org_id,
                 actor=ctx.user, request=request, metadata={"finding_id": finding.id})
    ctx.db.commit()
    return RemediationOut.model_validate(remediation)


@router.get("/{finding_id}/risk", response_model=list[RiskOut])
def risk_history(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    _get_finding(ctx, finding_id)
    rows = ctx.db.execute(
        select(RiskAssessment).where(RiskAssessment.finding_id == finding_id).order_by(RiskAssessment.calculated_at.desc())
    ).scalars().all()
    return [
        RiskOut(contextual_score=r.contextual_score, priority=r.priority, factors=r.factors,
                explanation=r.explanation, calculated_at=r.calculated_at)
        for r in rows
    ]


@router.get("/{finding_id}/similar")
def similar_findings(finding_id: str, ctx: OrgContext = Depends(require("findings:read"))):
    finding = _get_finding(ctx, finding_id)
    conditions = [(Finding.asset_id == finding.asset_id) & (Finding.category == finding.category)]
    if finding.cwe_id:
        conditions.append(Finding.cwe_id == finding.cwe_id)
    rows = ctx.db.execute(
        select(Finding).where(
            Finding.organization_id == ctx.org_id,
            Finding.id != finding.id,
            or_(*conditions),
        ).limit(50)
    ).scalars().all()
    return {
        "grouped_not_merged": True,
        "explanation": (
            "These findings share an asset/category or CWE. They are grouped for analyst convenience only; "
            "distinct evidence means they remain separate records unless their structural fingerprint matches."
        ),
        "items": [{"id": f.id, "title": f.title, "severity": f.severity, "asset_id": f.asset_id,
                   "location": f.location, "status": f.status, "fingerprint": f.fingerprint} for f in rows],
    }


@router.post("/{finding_id}/retest", status_code=status.HTTP_201_CREATED)
def request_retest(
    finding_id: str,
    request: Request,
    ctx: OrgContext = Depends(require("assessments:create")),
):
    finding = _get_finding(ctx, finding_id)
    asset = ctx.db.get(Asset, finding.asset_id)
    if asset is None or asset.deleted_at is not None:
        raise not_found("Asset")
    check_scan_quota(ctx.db, ctx.organization)
    profile = PROFILE_BY_ENGINE.get(finding.engine, "passive")
    engines = [finding.engine]
    assessment = Assessment(
        organization_id=ctx.org_id,
        project_id=finding.project_id,
        asset_id=finding.asset_id,
        name=f"Retest · {finding.title[:100]}",
        profile=profile,
        engines=engines,
        created_by=ctx.user.id,
        state=AssessmentState.PENDING.value,
        queued_at=utcnow(),
    )
    ctx.db.add(assessment)
    ctx.db.flush()
    for engine in engines:
        ctx.db.add(ScanJob(assessment_id=assessment.id, organization_id=ctx.org_id, engine=engine))
    ctx.db.flush()
    try:
        authorization = authz_service.assert_scan_allowed(ctx.db, assessment, engines[0])
        assessment.authorization_id = authorization.id
        assessment.state = AssessmentState.QUEUED.value
        record_assessment_usage(ctx.db, ctx.org_id, assessment.id)
    except ApiError as exc:
        assessment.state = AssessmentState.AUTHORIZATION_REQUIRED.value
        assessment.error_code = exc.code
        assessment.error_message = exc.message
    ctx.db.add(
        FindingEvent(
            finding_id=finding.id,
            actor_id=ctx.user.id,
            event_type="retest_scheduled",
            note=f"Retest assessment {assessment.id[:8]} created with {engines[0]}.",
            metadata_json={"assessment_id": assessment.id},
        )
    )
    if finding.status not in {FindingStatus.RESOLVED.value, FindingStatus.FALSE_POSITIVE.value, FindingStatus.RETEST_REQUIRED.value}:
        ctx.db.add(FindingEvent(finding_id=finding.id, actor_id=ctx.user.id, event_type="status_changed",
                                from_value=finding.status, to_value=FindingStatus.RETEST_REQUIRED.value,
                                note="A retest was requested."))
        finding.status = FindingStatus.RETEST_REQUIRED.value
    record_audit(ctx.db, action="finding.retest_requested", entity_type="finding", entity_id=finding.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"assessment_id": assessment.id})
    ctx.db.commit()
    if assessment.state == AssessmentState.QUEUED.value:
        enqueue_assessment(assessment.id)
    return {"assessment_id": assessment.id, "state": assessment.state}
