#!/bin/sh
set -eu

# Pilot start script: one container runs the API, the scan queue and the scheduler.
# They must share a process group because they share one artifact disk, and Render
# attaches a persistent disk to a single service.

alembic upgrade head

celery -A app.tasks.celery_app worker \
  --loglevel=INFO \
  --concurrency="${SCANNER_CONCURRENCY:-1}" \
  --max-tasks-per-child=20 \
  -Q vulnx-scans &
worker_pid=$!

# The application directory is read-only for the scanner user, so the beat
# schedule goes on the writable artifact folder.
celery -A app.tasks.celery_app beat --loglevel=INFO \
  --schedule "${VULNX_STORAGE_DIR:-/tmp/vulnx}/celerybeat-schedule" &
beat_pid=$!

stop_children() {
  kill "$worker_pid" "$beat_pid" 2>/dev/null || true
}
trap stop_children EXIT INT TERM

exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-10000}" \
  --proxy-headers --forwarded-allow-ips='*'
