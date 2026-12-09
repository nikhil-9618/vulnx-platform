"""Celery application and periodic jobs (scanner workers)."""
from __future__ import annotations

from celery import Celery
from celery.schedules import crontab

from app.core.config import settings
from app.services import monitoring

monitoring.init()

celery_app = Celery("vulnx", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_reject_on_worker_lost=True,
    broker_connection_retry_on_startup=True,
    task_soft_time_limit=settings.scan_timeout_seconds,
    task_time_limit=settings.scan_timeout_seconds + 120,
    task_default_queue="vulnx-scans",
    timezone="UTC",
    beat_schedule={
        "dispatch-schedules": {
            "task": "vulnx.dispatch_schedules",
            "schedule": crontab(minute="*/5"),
        },
    },
)


@celery_app.task(name="vulnx.run_assessment", bind=True, max_retries=0)
def run_assessment_task(self, assessment_id: str) -> None:  # noqa: ANN001
    from app.services.assessment_runner import execute_assessment

    try:
        execute_assessment(assessment_id)
    except Exception as exc:  # noqa: BLE001 - report, then let the queue mark the task failed
        monitoring.capture_exception(exc, context={"assessment_id": assessment_id, "task": "run_assessment"})
        raise


@celery_app.task(name="vulnx.dispatch_schedules")
def dispatch_schedules_task() -> int:
    from app.services.scheduler import dispatch_due_schedules

    return dispatch_due_schedules()
