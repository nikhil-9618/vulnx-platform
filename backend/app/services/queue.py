"""Assessment dispatch: Celery in production, bounded thread pool for local mode."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor

from app.core.config import settings

logger = logging.getLogger("vulnx.queue")

_executor = ThreadPoolExecutor(max_workers=max(1, settings.scan_max_concurrency), thread_name_prefix="vulnx-scan")


def enqueue_assessment(assessment_id: str, *, synchronous: bool = False) -> None:
    from app.services.assessment_runner import execute_assessment

    if synchronous:
        execute_assessment(assessment_id)
        return
    if settings.queue_mode == "celery":
        try:
            from app.tasks import run_assessment_task

            run_assessment_task.delay(assessment_id)
            logger.info("queued assessment %s on celery", assessment_id)
            return
        except Exception:  # noqa: BLE001 - broker outage must surface as a failed assessment, not a 500
            logger.exception("Celery dispatch failed; falling back to inline execution")
    _executor.submit(execute_assessment, assessment_id)
    logger.info("queued assessment %s on local executor", assessment_id)


def shutdown() -> None:
    _executor.shutdown(wait=False, cancel_futures=True)
