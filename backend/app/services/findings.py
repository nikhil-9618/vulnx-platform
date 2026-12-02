"""Finding normalization, fingerprint deduplication and persistence."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.constants import FindingStatus, Severity
from app.core.db import utcnow
from app.models import (
    Asset,
    Evidence,
    Finding,
    FindingEvent,
    FindingFingerprint,
    RiskAssessment,
)
from app.services.risk import prioritize
from app.services.scanners.base import RawFinding
from app.services.sanitize import clean_scanner_output

GENERIC_CWE_ALIASES = {
    "cwe-693": "protection mechanism failure",
    "cwe-200": "information exposure",
}


def _slug(value: str, limit: int = 80) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:limit]


SITE_WIDE_CATEGORIES = {"transport-security", "security-misconfiguration", "cors-misconfiguration"}


def normalize_location(raw: str | None) -> str:
    if not raw:
        return ""
    text = raw.strip()
    if "://" in text:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{host}{port}{parts.path.rstrip('/') or '/'}"
    return text.lower()


def finding_identity(
    *,
    asset_id: str,
    category: str,
    cwe_id: str | None,
    location: str | None,
    parameter: str | None,
    issue_key: str,
) -> dict:
    category_key = _slug(category)
    # Site-wide controls (HSTS, CSP, CORS policy) are properties of the asset, not a
    # single path; correlate them per asset while distinct issue keys stay separate.
    location_key = "" if category_key in SITE_WIDE_CATEGORIES else normalize_location(location)
    return {
        "asset_id": asset_id,
        "category": category_key,
        "cwe": (cwe_id or "").lower(),
        "location": location_key,
        "parameter": (parameter or "").lower(),
        "issue": _slug(issue_key),
    }


def fingerprint(components: dict) -> str:
    payload = "|".join(f"{k}={components[k]}" for k in sorted(components))
    return hashlib.sha256(payload.encode()).hexdigest()


def issue_key_for(raw: RawFinding) -> str:
    metadata = raw.metadata or {}
    for key in ("vulnerability_id", "zap_plugin_id", "check_id", "rule_id", "zap_alert_ref"):
        if metadata.get(key):
            return str(metadata[key])
    return raw.title


def _evidence_kind(engine: str) -> str:
    if engine == "semgrep":
        return "code_snippet"
    if engine in {"zap", "http_passive", "openapi"}:
        return "http_response"
    return "tool_output"


def record_finding(
    db: Session,
    *,
    org_id: str,
    asset: Asset,
    assessment_id: str | None,
    scan_job_id: str | None,
    raw: RawFinding,
    engine: str,
) -> tuple[Finding, bool]:
    components = finding_identity(
        asset_id=asset.id,
        category=raw.category,
        cwe_id=raw.cwe_id,
        location=raw.location,
        parameter=raw.parameter,
        issue_key=issue_key_for(raw),
    )
    digest = fingerprint(components)
    now = utcnow()
    existing = db.execute(
        select(Finding).where(Finding.organization_id == org_id, Finding.fingerprint == digest)
    ).scalar_one_or_none()

    score, priority, factors, explanation = prioritize(
        severity=raw.severity.value,
        confidence=raw.confidence,
        cvss_score=raw.cvss_score,
        asset_criticality=asset.criticality,
        asset_environment=asset.environment,
        data_classification=asset.data_classification,
        exploit_evidence=(raw.metadata or {}).get("exploit_evidence"),
    )

    if existing is not None:
        existing.last_seen_at = now
        existing.assessment_id = assessment_id
        existing.scan_job_id = scan_job_id
        existing.confidence = max(existing.confidence, raw.confidence)
        if raw.evidence and not existing.evidence_summary:
            existing.evidence_summary = clean_scanner_output(raw.evidence, 2000)
        if existing.status in {FindingStatus.FIXED, FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE, FindingStatus.RETEST_REQUIRED}:
            previous = existing.status
            existing.status = FindingStatus.NEW
            existing.resolved_at = None
            db.add(
                FindingEvent(
                    finding_id=existing.id,
                    event_type="reopened",
                    from_value=previous,
                    to_value=FindingStatus.NEW,
                    note="A later assessment observed this issue again; review is required.",
                )
            )
        db.add(
            FindingEvent(
                finding_id=existing.id,
                event_type="recurrence",
                note=f"Observed again by {engine}.",
                metadata_json={"assessment_id": assessment_id},
            )
        )
        existing.metadata_json = {
            **(existing.metadata_json or {}),
            "last_engine": engine,
            "recurrence_count": int((existing.metadata_json or {}).get("recurrence_count", 0)) + 1,
        }
        db.flush()
        return existing, False

    location_value = (raw.location or "")[:2000] or None
    finding = Finding(
        organization_id=org_id,
        project_id=asset.project_id,
        asset_id=asset.id,
        assessment_id=assessment_id,
        scan_job_id=scan_job_id,
        title=raw.title[:300],
        description=raw.description[:8000],
        category=raw.category[:80],
        engine=engine,
        severity=raw.severity.value,
        original_severity=raw.severity.value,
        confidence=round(float(raw.confidence), 2),
        cwe_id=raw.cwe_id,
        owasp_category=raw.owasp_category,
        cvss_score=raw.cvss_score,
        cvss_vector=raw.cvss_vector,
        location=location_value,
        line_start=raw.line_start,
        line_end=raw.line_end,
        parameter=(raw.parameter or None) and str(raw.parameter)[:300],
        evidence_summary=clean_scanner_output(raw.evidence or "", 2000) or None,
        remediation_hint=(raw.remediation or None),
        fingerprint=digest,
        status=FindingStatus.NEW.value,
        risk_score=score,
        risk_priority=priority,
        risk_explanation=explanation,
        first_seen_at=now,
        last_seen_at=now,
        metadata_json={**(raw.metadata or {}), "last_engine": engine},
    )
    db.add(finding)
    db.flush()
    db.add(
        FindingFingerprint(
            finding_id=finding.id,
            hash=digest,
            components=components,
        )
    )
    db.add(
        FindingEvent(
            finding_id=finding.id,
            event_type="created",
            to_value=FindingStatus.NEW,
            note=f"Discovered by {engine}.",
            metadata_json={"assessment_id": assessment_id},
        )
    )
    db.add(
        RiskAssessment(
            finding_id=finding.id,
            contextual_score=score,
            priority=priority,
            factors=factors,
            explanation=explanation,
        )
    )
    evidence_text = clean_scanner_output(raw.evidence or "", 12000)
    if evidence_text:
        db.add(
            Evidence(
                finding_id=finding.id,
                kind=_evidence_kind(engine),
                content=evidence_text,
                checksum=hashlib.sha256(evidence_text.encode()).hexdigest(),
                redacted=True,
                created_by=None,
            )
        )
    db.flush()
    return finding, True


def recalculate_risk(db: Session, finding: Finding) -> None:
    asset = db.get(Asset, finding.asset_id)
    if asset is None:
        return
    score, priority, factors, explanation = prioritize(
        severity=finding.severity,
        confidence=finding.confidence,
        cvss_score=finding.cvss_score,
        asset_criticality=asset.criticality,
        asset_environment=asset.environment,
        data_classification=asset.data_classification,
        exploit_evidence=(finding.metadata_json or {}).get("exploit_evidence"),
    )
    finding.risk_score = score
    finding.risk_priority = priority
    finding.risk_explanation = explanation
    db.add(
        RiskAssessment(
            finding_id=finding.id,
            contextual_score=score,
            priority=priority,
            factors=factors,
            explanation=explanation,
        )
    )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
