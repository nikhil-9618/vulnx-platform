"""Assessment execution: state machine, scanner dispatch, dedup, risk and reporting.

Runs in the API process for development (inline mode) or inside a Celery worker
for production. Each engine is re-authorized immediately before it runs.
"""
from __future__ import annotations

import logging
import shutil
import tempfile
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select

from app.core.config import settings
from app.core.constants import OPEN_STATES, AssessmentState, Severity
from app.core.crypto import decrypt_json
from app.core.db import SessionLocal, utcnow
from app.models import (
    Asset,
    AssetComponent,
    Assessment,
    AuditLog,
    Finding,
    OrganizationMember,
    ScanJob,
    UsageRecord,
)
from app.services import authorizations as authz_service
from app.services.audit import record_audit
from app.services.findings import record_finding
from app.services.notifications import notify_admins
from app.services.sanitize import clean_scanner_output
from app.services.scanners.base import ScanCancelled, ScanContext, ScanTimeout, ScannerUnavailable
from app.services.scanners.registry import get_scanner

logger = logging.getLogger("vulnx.assessment")

_cancel_events: dict[str, threading.Event] = {}
_cancel_lock = threading.Lock()


def _event(assessment_id: str) -> threading.Event:
    with _cancel_lock:
        return _cancel_events.setdefault(assessment_id, threading.Event())


def request_cancel(assessment_id: str) -> None:
    _event(assessment_id).set()


def clear_cancel(assessment_id: str) -> None:
    with _cancel_lock:
        _cancel_events.pop(assessment_id, None)


def _is_cancelled(assessment_id: str) -> bool:
    if _event(assessment_id).is_set():
        return True
    with SessionLocal() as check:
        state = check.execute(select(Assessment.state).where(Assessment.id == assessment_id)).scalar_one_or_none()
    return state == AssessmentState.CANCELLED.value


def _usage_period() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def ensure_usage(db, assessment: Assessment) -> None:
    exists = db.execute(
        select(UsageRecord.id).where(
            UsageRecord.assessment_id == assessment.id, UsageRecord.kind == "assessment"
        )
    ).first()
    if exists is None:
        db.add(
            UsageRecord(
                organization_id=assessment.organization_id,
                kind="assessment",
                quantity=1,
                period=_usage_period(),
                assessment_id=assessment.id,
            )
        )
        db.flush()


def _ensure_jobs(db, assessment: Assessment) -> list[ScanJob]:
    existing = {
        job.engine: job
        for job in db.execute(select(ScanJob).where(ScanJob.assessment_id == assessment.id)).scalars().all()
    }
    for engine in assessment.engines:
        if engine not in existing:
            job = ScanJob(
                assessment_id=assessment.id,
                organization_id=assessment.organization_id,
                engine=engine,
                state="pending",
            )
            db.add(job)
            db.flush()
            existing[engine] = job
    return list(existing.values())


def _upsert_components(db, asset_id: str, components) -> int:
    created = 0
    limited = components[:5000]
    for component in limited:
        exists = db.execute(
            select(AssetComponent.id).where(
                AssetComponent.asset_id == asset_id,
                AssetComponent.name == component.name,
                AssetComponent.version == component.version,
                AssetComponent.ecosystem == component.ecosystem,
            )
        ).first()
        if exists is None:
            db.add(
                AssetComponent(
                    asset_id=asset_id,
                    name=component.name[:300],
                    version=(component.version or None) and component.version[:100],
                    ecosystem=(component.ecosystem or None) and component.ecosystem[:40],
                    purl=component.purl,
                    license=component.license,
                    is_direct=component.is_direct,
                )
            )
            created += 1
    db.flush()
    return created


def execute_assessment(assessment_id: str) -> None:
    db = SessionLocal()
    workdir: Path | None = None
    try:
        assessment = db.get(Assessment, assessment_id)
        if assessment is None:
            return
        if assessment.state == AssessmentState.CANCELLED.value:
            return
        if assessment.state not in {AssessmentState.QUEUED.value, AssessmentState.RUNNING.value}:
            logger.info("assessment %s is %s; nothing to execute", assessment_id, assessment.state)
            return
        asset = db.get(Asset, assessment.asset_id)
        if asset is None:
            _fail_assessment(db, assessment, "asset_missing", "The asset no longer exists.")
            db.commit()
            return

        assessment.state = AssessmentState.RUNNING.value
        assessment.started_at = assessment.started_at or utcnow()
        assessment.finished_at = None
        assessment.error_code = None
        assessment.error_message = None
        assessment.progress = 1
        ensure_usage(db, assessment)
        db.commit()

        jobs = _ensure_jobs(db, assessment)
        total = max(1, len(jobs))
        completed = 0
        failures: list[ScanJob] = []
        new_findings_total = 0
        critical_new = 0
        workdir = Path(tempfile.mkdtemp(prefix=f"vulnx-{assessment_id[:8]}-", dir=str(settings.storage_path / "tmp") if (settings.storage_path / "tmp").exists() else None))
        deadline = utcnow() + timedelta(seconds=settings.scan_timeout_seconds)

        for job in jobs:
            if job.state == "completed":
                completed += 1
                continue
            if _is_cancelled(assessment_id):
                job.state = "cancelled"
                db.commit()
                break
            job.state = "running"
            job.started_at = utcnow()
            job.progress = 1
            db.commit()
            try:
                authorization = authz_service.assert_scan_allowed(db, assessment, job.engine)
                scope = authz_service.scope_rules(db, authorization)
                scanner = get_scanner(job.engine)
                metadata = dict(asset.metadata_json or {})
                ctx = ScanContext(
                    organization_id=assessment.organization_id,
                    assessment_id=assessment.id,
                    asset_id=asset.id,
                    asset_type=asset.type,
                    identifier=asset.identifier,
                    profile=assessment.profile,
                    scope=scope,
                    workdir=workdir,
                    deadline=deadline,
                    cancelled=lambda: _is_cancelled(assessment_id),
                    settings={
                        "timeout": max(30, int(settings.scan_timeout_seconds * 0.8)),
                        "zap_active": assessment.profile == "authorized_active",
                        "passive_wait_seconds": 45,
                    },
                    metadata=metadata,
                )
                result = scanner.run(ctx)
                for raw in result.findings:
                    finding, created = record_finding(
                        db,
                        org_id=assessment.organization_id,
                        asset=asset,
                        assessment_id=assessment.id,
                        scan_job_id=job.id,
                        raw=raw,
                        engine=job.engine,
                    )
                    if created:
                        new_findings_total += 1
                        if finding.severity == Severity.CRITICAL.value:
                            critical_new += 1
                components = _upsert_components(db, asset.id, result.components)
                job.state = "completed"
                job.progress = 100
                job.stats = {
                    "findings": len(result.findings),
                    "components_recorded": components,
                    "notes": result.notes[:10],
                    **{k: v for k, v in result.stats.items() if k not in {"endpoints", "evidence_headers"}},
                }
                job.finished_at = utcnow()
            except ScanCancelled:
                job.state = "cancelled"
                job.finished_at = utcnow()
                db.commit()
                break
            except ScannerUnavailable as exc:
                job.state = "failed"
                job.error_code = exc.code
                job.error_message = clean_scanner_output(f"{exc.message} {exc.hint or ''}".strip(), 700)
                job.finished_at = utcnow()
                failures.append(job)
            except ScanTimeout as exc:
                job.state = "failed"
                job.error_code = "scan_timeout"
                job.error_message = clean_scanner_output(str(exc), 400) or "Scan exceeded its time budget"
                job.finished_at = utcnow()
                failures.append(job)
            except Exception as exc:  # noqa: BLE001 - never leak internals to customers
                logger.exception("scanner %s failed for assessment %s", job.engine, assessment_id)
                job.state = "failed"
                job.error_code = "scanner_error"
                job.error_message = f"{type(exc).__name__}: internal scanner error (see worker logs)"
                job.finished_at = utcnow()
                failures.append(job)
            if job.state == "completed":
                completed += 1
            assessment.progress = min(99, int((completed / total) * 100))
            db.commit()

        db.refresh(assessment)
        cancelled = assessment.state == AssessmentState.CANCELLED.value or _is_cancelled(assessment_id)
        now = utcnow()
        started = assessment.started_at or now
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        finding_rows = db.execute(select(Finding).where(Finding.assessment_id == assessment.id)).scalars().all()
        severity_counts = {s.value: 0 for s in Severity}
        for finding in finding_rows:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
        completed_jobs = len([job for job in jobs if job.state == "completed"])

        if cancelled:
            assessment.state = AssessmentState.CANCELLED.value
            assessment.cancelled_at = now
            assessment.error_code = "cancelled"
            assessment.error_message = "Assessment was cancelled."
        elif completed_jobs == 0 and jobs:
            first = failures[0] if failures else None
            assessment.state = AssessmentState.FAILED.value
            assessment.error_code = first.error_code if first else "scan_failed"
            assessment.error_message = (
                clean_scanner_output(first.error_message or "", 700) if first
                else "No engine completed successfully."
            )
        else:
            assessment.state = AssessmentState.COMPLETED.value
            assessment.progress = 100
        assessment.finished_at = now
        assessment.summary = {
            "severity_counts": severity_counts,
            "new_findings": new_findings_total,
            "total_findings_observed": len(finding_rows),
            "engines_total": len(jobs),
            "engines_completed": completed_jobs,
            "engines_failed": len([j for j in jobs if j.state == "failed"]),
            "partial": bool(failures) and completed_jobs > 0,
            "limitations": [j.error_message for j in failures if j.error_message][:5],
            "duration_seconds": int((now - started).total_seconds()),
        }
        record_audit(
            db,
            action=f"assessment.{assessment.state}",
            entity_type="assessment",
            entity_id=assessment.id,
            organization_id=assessment.organization_id,
            metadata={"new_findings": new_findings_total, "severity_counts": severity_counts},
        )
        if assessment.state == AssessmentState.COMPLETED.value:
            notify_admins(
                db,
                assessment.organization_id,
                event="assessment.completed",
                title=f"Assessment completed: {assessment.name}",
                body=(
                    f"{asset.name}: {new_findings_total} new findings"
                    + (f" ({critical_new} critical)." if critical_new else ".")
                    + (" Some engines failed; results are partial." if failures else "")
                ),
                link=f"/assessments/{assessment.id}",
                severity="critical" if critical_new else "info",
            )
        elif assessment.state == AssessmentState.FAILED.value:
            notify_admins(
                db,
                assessment.organization_id,
                event="assessment.failed",
                title=f"Assessment failed: {assessment.name}",
                body=(assessment.error_message or "The assessment could not complete.")[:500],
                link=f"/assessments/{assessment.id}",
                severity="high",
            )
        db.commit()
    except Exception:  # noqa: BLE001 - last-resort guard so a job never hangs in RUNNING
        logger.error("assessment runner crashed:\n%s", traceback.format_exc())
        db.rollback()
        try:
            assessment = db.get(Assessment, assessment_id)
            if assessment is not None and assessment.state not in {s.value for s in [AssessmentState.COMPLETED, AssessmentState.CANCELLED]}:
                _fail_assessment(db, assessment, "runner_error", "The assessment runner encountered an internal error.")
                db.commit()
        except Exception:  # pragma: no cover
            logger.exception("could not mark assessment failed")
    finally:
        if workdir and workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
        clear_cancel(assessment_id)
        db.close()


def _fail_assessment(db, assessment: Assessment, code: str, message: str) -> None:
    assessment.state = AssessmentState.FAILED.value
    assessment.error_code = code
    assessment.error_message = message
    assessment.finished_at = utcnow()
    record_audit(
        db,
        action="assessment.failed",
        entity_type="assessment",
        entity_id=assessment.id,
        organization_id=assessment.organization_id,
        metadata={"code": code},
    )


def assessment_progress_snapshot(assessment_id: str) -> dict | None:
    with SessionLocal() as db:
        assessment = db.get(Assessment, assessment_id)
        if assessment is None:
            return None
        jobs = db.execute(select(ScanJob).where(ScanJob.assessment_id == assessment_id)).scalars().all()
        counts = db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.assessment_id == assessment_id)
            .group_by(Finding.severity)
        ).all()
        return {
            "id": assessment.id,
            "state": assessment.state,
            "progress": assessment.progress,
            "error_code": assessment.error_code,
            "error_message": assessment.error_message,
            "summary": assessment.summary,
            "finding_counts": {severity: int(count) for severity, count in counts},
            "jobs": [
                {
                    "engine": job.engine,
                    "state": job.state,
                    "progress": job.progress,
                    "error_code": job.error_code,
                    "error_message": job.error_message,
                }
                for job in jobs
            ],
            "finished_at": assessment.finished_at.isoformat() if assessment.finished_at else None,
        }
