#!/bin/sh
set -eu

# Scanner workers execute untrusted scanner output, never untrusted code.
# The container is expected to run with:
#   --read-only --tmpfs /tmp/vulnx:rw,noexec,nosuid,size=512m
#   --cap-drop ALL --security-opt no-new-privileges
#   --memory 1g --cpus 1 --pids-limit 256
#   egress restricted to the target and scanner endpoints

# VULNX_ROLE=all runs the API, the queue and the scheduler in this one container.
# It is used by the single-service Render pilot, where they share an artifact disk.
if [ "${VULNX_ROLE:-worker}" = "all" ]; then
  exec /usr/local/bin/start-all.sh
fi

if [ "${VULNX_QUEUE_MODE:-celery}" != "celery" ]; then
  echo "scanner worker requires VULNX_QUEUE_MODE=celery" >&2
  exit 1
fi

exec celery -A app.tasks.celery_app worker \
  --loglevel=INFO \
  --concurrency="${SCANNER_CONCURRENCY:-2}" \
  --max-tasks-per-child=20 \
  -Q vulnx-scans
