"""Build evidence-bound context cards for AI answers.

Only persisted VulnX records are used. Third-party text (scanner messages, code
snippets, evidence) is fenced and explicitly marked untrusted.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.constants import OPEN_STATES, RESOLVED_STATES, Severity
from app.core.errors import not_found
from app.models import Asset, Assessment, Evidence, Finding, Project, Remediation
from app.services.sanitize import fenced_untrusted, scrub_secrets


def ref_for(finding: Finding) -> str:
    return f"F-{finding.id[:8]}"


def card_for(db: Session, finding: Finding, *, include_evidence: bool = True) -> dict:
    asset = db.get(Asset, finding.asset_id)
    project = db.get(Project, finding.project_id) if finding.project_id else None
    evidence_rows = []
    if include_evidence:
        evidence_rows = (
            db.execute(select(Evidence).where(Evidence.finding_id == finding.id).order_by(Evidence.created_at).limit(2))
            .scalars()
            .all()
        )
    remediation = db.execute(
        select(Remediation).where(Remediation.finding_id == finding.id).order_by(Remediation.created_at.desc()).limit(1)
    ).scalar_one_or_none()
    return {
        "ref": ref_for(finding),
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "category": finding.category,
        "engine": finding.engine,
        "cwe": finding.cwe_id,
        "cvss": finding.cvss_score,
        "confidence": finding.confidence,
        "risk_score": finding.risk_score,
        "risk_priority": finding.risk_priority,
        "risk_explanation": finding.risk_explanation,
        "location": finding.location,
        "lines": [finding.line_start, finding.line_end],
        "parameter": finding.parameter,
        "description": scrub_secrets(finding.description or "")[:2500],
        "evidence_summary": scrub_secrets(finding.evidence_summary or "")[:1500],
        "remediation_hint": finding.remediation_hint,
        "asset": None
        if asset is None
        else {
            "name": asset.name,
            "type": asset.type,
            "environment": asset.environment,
            "criticality": asset.criticality,
            "verified": asset.verification_status,
        },
        "project": project.name if project else None,
        "first_seen": finding.first_seen_at.isoformat() if finding.first_seen_at else None,
        "last_seen": finding.last_seen_at.isoformat() if finding.last_seen_at else None,
        "evidence": [
            {"kind": row.kind, "untrusted_content": fenced_untrusted("EVIDENCE", row.content, 2000)} for row in evidence_rows
        ],
        "existing_remediation": None
        if remediation is None
        else {"status": remediation.status, "root_cause": remediation.root_cause[:1200]},
    }


def org_snapshot(db: Session, org_id: str) -> dict:
    open_by_severity = dict(
        db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.organization_id == org_id, Finding.status.in_([s.value for s in OPEN_STATES]))
            .group_by(Finding.severity)
        ).all()
    )
    resolved = db.execute(
        select(func.count(Finding.id)).where(
            Finding.organization_id == org_id, Finding.status.in_([s.value for s in RESOLVED_STATES])
        )
    ).scalar_one()
    assets = db.execute(select(func.count(Asset.id)).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None))).scalar_one()
    assessments = db.execute(select(func.count(Assessment.id)).where(Assessment.organization_id == org_id)).scalar_one()
    return {
        "assets": int(assets),
        "assessments": int(assessments),
        "open_by_severity": {s.value: int(open_by_severity.get(s.value, 0)) for s in Severity},
        "open_total": sum(int(v) for v in open_by_severity.values()),
        "resolved_total": int(resolved),
        "as_of": datetime.now(timezone.utc).isoformat(),
    }


def top_findings(db: Session, org_id: str, limit: int = 8, project_id: str | None = None) -> list[Finding]:
    stmt = select(Finding).where(
        Finding.organization_id == org_id, Finding.status.in_([s.value for s in OPEN_STATES])
    )
    if project_id:
        stmt = stmt.where(Finding.project_id == project_id)
    return list(db.execute(stmt.order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc()).limit(limit)).scalars())


def recent_assessments(db: Session, org_id: str, limit: int = 2, project_id: str | None = None) -> list[Assessment]:
    stmt = select(Assessment).where(
        Assessment.organization_id == org_id, Assessment.state.in_(["completed", "failed"])
    )
    if project_id:
        stmt = stmt.where(Assessment.project_id == project_id)
    return list(db.execute(stmt.order_by(Assessment.finished_at.desc()).limit(limit)).scalars())


def build_context(db: Session, *, org_id: str, payload, user_id: str) -> tuple[dict, list[str]]:
    """Returns (context, allowed_reference_ids)."""
    context: dict = {"snapshot": org_snapshot(db, org_id), "question": payload.question}
    refs: list[str] = []
    focus: Finding | None = None
    if payload.finding_id:
        focus = db.get(Finding, payload.finding_id)
        if focus is None or focus.organization_id != org_id:
            raise not_found("Finding")
        card = card_for(db, focus)
        context["focus_finding"] = card
        refs.append(card["ref"])
    if payload.assessment_id:
        assessment = db.get(Assessment, payload.assessment_id)
        if assessment is None or assessment.organization_id != org_id:
            raise not_found("Assessment")
        context["assessment"] = {
            "name": assessment.name,
            "state": assessment.state,
            "profile": assessment.profile,
            "engines": assessment.engines,
            "summary": assessment.summary,
            "finished_at": assessment.finished_at.isoformat() if assessment.finished_at else None,
        }
    if payload.asset_id:
        asset = db.get(Asset, payload.asset_id)
        if asset is None or asset.organization_id != org_id:
            raise not_found("Asset")
        context["asset"] = {"name": asset.name, "type": asset.type, "environment": asset.environment}

    top = top_findings(db, org_id, project_id=payload.project_id, limit=8 if focus else 10)
    context["findings"] = [card_for(db, finding, include_evidence=False) for finding in top]
    refs.extend(card["ref"] for card in context["findings"])
    if focus is None and top:
        context["focus_finding"] = context["findings"][0]
    context["recent_assessments"] = [
        {
            "name": a.name,
            "state": a.state,
            "finished_at": a.finished_at.isoformat() if a.finished_at else None,
            "summary": a.summary,
        }
        for a in recent_assessments(db, org_id, project_id=payload.project_id)
    ]
    return context, sorted(set(refs))


def comparison_context(db: Session, org_id: str, project_id: str | None) -> dict:
    assessments = recent_assessments(db, org_id, limit=2, project_id=project_id)
    if len(assessments) < 2:
        return {"available": False, "reason": "At least two completed assessments are required for a comparison."}
    current, previous = assessments[0], assessments[1]
    current_ids = set(
        db.execute(select(Finding.id).where(Finding.assessment_id == current.id)).scalars()
    )
    previous_ids = set(
        db.execute(select(Finding.id).where(Finding.assessment_id == previous.id)).scalars()
    )
    return {
        "available": True,
        "previous": {"name": previous.name, "finished_at": previous.finished_at.isoformat() if previous.finished_at else None, "summary": previous.summary},
        "current": {"name": current.name, "finished_at": current.finished_at.isoformat() if current.finished_at else None, "summary": current.summary},
        "new_finding_ids": list(current_ids - previous_ids),
        "carried_forward_ids": list(current_ids & previous_ids),
        "not_reexposed_ids": list(previous_ids - current_ids),
    }
