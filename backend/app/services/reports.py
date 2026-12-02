"""Professional assessment reports: PDF, CSV and JSON."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import Severity
from app.core.errors import bad_request, not_found
from app.models import Assessment, Asset, Evidence, Finding, Organization, Project, Remediation, Report, User
from app.services.sanitize import clean_scanner_output

DISCLAIMER = (
    "A completed assessment reflects the checks that were configured and successfully executed at a point in time. "
    "It does not guarantee that the application, API, mobile build or dependencies are free of vulnerabilities. "
    "Coverage gaps, scanner limitations, authentication boundaries and business-logic flaws may not be represented. "
    "VulnX contextual priority scores are not CVSS scores."
)


def _storage_path(org_id: str, report_id: str, fmt: str) -> Path:
    directory = settings.storage_path / "reports" / org_id
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{report_id}.{fmt}"


def _collect(db: Session, assessment: Assessment) -> dict:
    org = db.get(Organization, assessment.organization_id)
    project = db.get(Project, assessment.project_id) if assessment.project_id else None
    asset = db.get(Asset, assessment.asset_id)
    creator = db.get(User, assessment.created_by)
    findings = db.execute(
        select(Finding).where(Finding.assessment_id == assessment.id).order_by(Finding.risk_score.desc())
    ).scalars().all()
    evidence_counts = dict(
        db.execute(
            select(Evidence.finding_id, func.count(Evidence.id))
            .where(Evidence.finding_id.in_([f.id for f in findings] or ["none"]))
            .group_by(Evidence.finding_id)
        ).all()
    )
    remediations = {
        r.finding_id: r
        for r in db.execute(
            select(Remediation).where(Remediation.finding_id.in_([f.id for f in findings] or ["none"]))
        ).scalars()
    }
    return {
        "org": org,
        "project": project,
        "asset": asset,
        "creator": creator,
        "findings": findings,
        "evidence_counts": evidence_counts,
        "remediations": remediations,
        "generated_at": datetime.now(timezone.utc),
    }


def _report_dict(assessment: Assessment, data: dict) -> dict:
    org, asset, project = data["org"], data["asset"], data["project"]
    severity_counts = {s.value: 0 for s in Severity}
    for finding in data["findings"]:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
    return {
        "meta": {
            "product": "VulnX",
            "organization": org.name if org else None,
            "organization_slug": org.slug if org else None,
            "project": project.name if project else None,
            "assessment": assessment.name,
            "assessment_id": assessment.id,
            "profile": assessment.profile,
            "engines": assessment.engines,
            "state": assessment.state,
            "created_at": assessment.created_at.isoformat(),
            "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
            "finished_at": assessment.finished_at.isoformat() if assessment.finished_at else None,
            "generated_at": data["generated_at"].isoformat(),
            "generated_by": data["creator"].email if data["creator"] else None,
        },
        "scope": {
            "asset": asset.name if asset else None,
            "asset_type": asset.type if asset else None,
            "identifier": asset.identifier if asset else None,
            "environment": asset.environment if asset else None,
            "criticality": asset.criticality if asset else None,
            "verification": asset.verification_status if asset else None,
        },
        "summary": {
            "severity_counts": severity_counts,
            "total_findings": len(data["findings"]),
            "assessment_summary": assessment.summary,
            "engines_failed": len([j for j in assessment.summary.get("limitations", [])]) if assessment.summary else 0,
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "engine": f.engine,
                "category": f.category,
                "cwe": f.cwe_id,
                "cvss": f.cvss_score,
                "confidence": f.confidence,
                "contextual_score": f.risk_score,
                "contextual_priority": f.risk_priority,
                "location": f.location,
                "parameter": f.parameter,
                "evidence_summary": f.evidence_summary,
                "remediation": f.remediation_hint,
                "evidence_records": int(data["evidence_counts"].get(f.id, 0)),
                "remediation_status": data["remediations"].get(f.id).status if data["remediations"].get(f.id) else None,
            }
            for f in data["findings"]
        ],
        "limitations": assessment.summary.get("limitations", []) if assessment.summary else [],
        "disclaimer": DISCLAIMER,
    }


def _pdf_bytes(payload: dict) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="VulnXTitle", parent=styles["Title"], fontSize=20, textColor=colors.HexColor("#0b1220")))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.HexColor("#475569")))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6, textColor=colors.HexColor("#0f172a")))
    body = styles["BodyText"]
    story = [
        Paragraph("VulnX Security Assessment Report", styles["VulnXTitle"]),
        Paragraph(clean_scanner_output(payload["meta"]["assessment"], 200), body),
        Spacer(1, 8),
    ]
    meta_rows = [
        ["Organization", payload["meta"]["organization"] or "—"],
        ["Project", payload["meta"]["project"] or "—"],
        ["Assessment date", payload["meta"]["finished_at"] or payload["meta"]["created_at"]],
        ["Profile", payload["meta"]["profile"]],
        ["Engines", ", ".join(payload["meta"]["engines"])],
        ["Status", payload["meta"]["state"]],
        ["Generated", payload["meta"]["generated_at"]],
    ]
    table = Table(meta_rows, colWidths=[45 * mm, 120 * mm])
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story += [table, Paragraph("Scope", styles["Section"])]
    scope = payload["scope"]
    story.append(Paragraph(
        f"{scope['asset'] or '—'} ({scope['asset_type'] or '—'}) · {scope['identifier'] or ''} · "
        f"environment {scope['environment'] or '—'} · criticality {scope['criticality'] or '—'} · "
        f"ownership {scope['verification'] or 'unverified'}",
        body,
    ))
    counts = payload["summary"]["severity_counts"]
    story.append(Paragraph("Executive summary", styles["Section"]))
    story.append(Paragraph(
        f"{payload['summary']['total_findings']} findings were recorded by the engines that completed. "
        f"Critical: {counts.get('critical', 0)}, High: {counts.get('high', 0)}, Medium: {counts.get('medium', 0)}, "
        f"Low: {counts.get('low', 0)}, Info: {counts.get('info', 0)}. "
        f"{'Partial results: one or more engines failed.' if payload['limitations'] else 'All configured engines completed.'}",
        body,
    ))
    story.append(Paragraph("Vulnerability breakdown", styles["Section"]))
    breakdown = [["Severity", "Count"]] + [[sev.capitalize(), str(counts.get(sev, 0))] for sev in ("critical", "high", "medium", "low", "info")]
    t = Table(breakdown, colWidths=[60 * mm, 30 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story += [t, PageBreak(), Paragraph("Findings", styles["Section"])]
    ordered = [f for f in payload["findings"] if f["severity"] in {"critical", "high"}] or payload["findings"]
    if not ordered:
        story.append(Paragraph("No findings were recorded by this assessment. This does not prove the target is secure.", body))
    for index, finding in enumerate(ordered[:60], start=1):
        story.append(Paragraph(
            f"{index}. [{finding['severity'].upper()}] {clean_scanner_output(finding['title'], 200)}", styles["Heading3"]
        ))
        story.append(Paragraph(
            f"Status: {finding['status']} · Engine: {finding['engine']} · CWE: {finding['cwe'] or '—'} · "
            f"CVSS: {finding['cvss'] if finding['cvss'] is not None else '—'} · "
            f"VulnX contextual priority: {finding['contextual_priority']} ({finding['contextual_score']}/100, not CVSS)",
            styles["Small"],
        ))
        if finding["location"]:
            story.append(Paragraph(f"Location: {clean_scanner_output(finding['location'], 300)}", styles["Small"]))
        story.append(Paragraph(clean_scanner_output(finding["evidence_summary"] or "No evidence summary stored.", 1500), body))
        story.append(Paragraph(
            f"<b>Remediation.</b> {clean_scanner_output(finding['remediation'] or 'Refer to the finding record for guidance.', 800)}",
            body,
        ))
        story.append(Spacer(1, 6))
    story.append(PageBreak())
    story.append(Paragraph("Limitations", styles["Section"]))
    if payload["limitations"]:
        for limitation in payload["limitations"]:
            story.append(Paragraph(f"• {clean_scanner_output(limitation, 400)}", body))
    else:
        story.append(Paragraph("No engine failures were recorded for this assessment.", body))
    story.append(Paragraph(
        "Passive checks cannot detect business-logic flaws. Authenticated coverage depends on the test accounts and "
        "scope supplied. Dependency findings reflect the vulnerability database at scan time.",
        body,
    ))
    story.append(Paragraph("Disclaimer", styles["Section"]))
    story.append(Paragraph(payload["disclaimer"], styles["Small"]))
    doc.build(story)
    return buffer.getvalue()


def generate_report(db: Session, *, organization_id: str, assessment_id: str, fmt: str, user: User) -> Report:
    assessment = db.get(Assessment, assessment_id)
    if assessment is None or assessment.organization_id != organization_id:
        raise not_found("Assessment")
    if fmt not in {"pdf", "csv", "json"}:
        raise bad_request("Unsupported report format")
    if assessment.state != "completed" and assessment.state != "failed":
        raise bad_request("Reports are available once the assessment has finished", code="assessment_not_finished")
    data = _collect(db, assessment)
    payload = _report_dict(assessment, data)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    filename = f"vulnx-{data['org'].slug if data['org'] else 'report'}-{assessment.id[:8]}-{stamp}.{fmt}"
    report = Report(
        organization_id=organization_id,
        project_id=assessment.project_id,
        assessment_id=assessment.id,
        format=fmt,
        state="generating",
        filename=filename,
        generated_by=user.id,
    )
    db.add(report)
    db.flush()
    try:
        if fmt == "pdf":
            content = _pdf_bytes(payload)
        elif fmt == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["ID", "Severity", "Status", "Title", "Category", "CWE", "CVSS", "Contextual score", "Contextual priority", "Engine", "Location", "Evidence records", "Remediation status"])
            for finding in payload["findings"]:
                writer.writerow([
                    finding["id"], finding["severity"], finding["status"], finding["title"], finding["category"],
                    finding["cwe"] or "", finding["cvss"] if finding["cvss"] is not None else "",
                    finding["contextual_score"], finding["contextual_priority"], finding["engine"],
                    finding["location"] or "", finding["evidence_records"], finding["remediation_status"] or "",
                ])
            writer.writerow([])
            writer.writerow(["Disclaimer", payload["disclaimer"]])
            content = buffer.getvalue().encode()
        else:
            content = json.dumps(payload, indent=2, default=str).encode()
        path = _storage_path(organization_id, report.id, fmt)
        path.write_bytes(content)
        report.storage_key = str(path.relative_to(settings.storage_path))
        report.checksum = hashlib.sha256(content).hexdigest()
        report.size_bytes = len(content)
        report.state = "ready"
    except Exception as exc:  # noqa: BLE001 - report failures are reported, not hidden
        report.state = "failed"
        report.error = f"{type(exc).__name__}: report generation failed"[:500]
    db.flush()
    return report


def report_path(report: Report) -> Path:
    if not report.storage_key:
        raise not_found("Report file")
    path = (settings.storage_path / report.storage_key).resolve()
    if not str(path).startswith(str(settings.storage_path.resolve())) or not path.exists():
        raise not_found("Report file")
    return path
