# VulnX scanner workers

Scanner workers run assessment jobs outside the public API process. They are treated as
an untrusted-code execution environment: scanners parse attacker-controlled HTTP,
source code, dependency metadata and mobile packages.

## Runtime model

- Celery worker on the `vulnx-scans` queue (`app.tasks.celery_app`).
- Non-root user `10002`, read-only root filesystem, all capabilities dropped,
  `no-new-privileges`, memory/CPU/PID limits, bounded `/tmp` and artifact access.
- Network egress must be restricted to approved targets plus the configured scanner
  APIs (ZAP/MobSF). Never give workers access to cloud metadata endpoints.
- Jobs are authorized before every engine run through
  `app/services/authorizations.assert_scan_allowed`, which requires:
  1. an asset with `verification_status = verified`,
  2. an approved, unexpired authorization whose scope covers the engine,
  3. a second-party approver (creators cannot approve their own scope).
- Cancellation is cooperative: the API sets the assessment state and signals the
  runner; the worker checks between steps and enforces wall-clock timeouts.
- Scanner output is sanitized and secret-scrubbed before persistence. Temporary
  artifacts are deleted after extraction, and uploads are checksummed first.

## Engines

| Engine | Binary / API | Notes |
| --- | --- | --- |
| `http_passive` | built into the API package | Headers, TLS, cookies, CORS, disclosure, safe GET/HEAD/OPTIONS only |
| `zap` | `VULNX_ZAP_API_URL` | Baseline/passive; active profiles require explicit path scope |
| `semgrep` | `VULNX_SEMGREP_BIN` | Metrics disabled, JSON output, rules pinned by deployment |
| `osv-scanner` | `VULNX_OSV_SCANNER_BIN` | Repository dependency inventory |
| `trivy` | `VULNX_TRIVY_BIN` | Container image and filesystem scanning |
| `mobsf` | `VULNX_MOBSF_URL` + key | Static analysis only; packages are never executed |

If an engine is unavailable the job fails with an actionable `ScannerUnavailable`
message. Findings are never simulated or borrowed from another scan.

## Commands

```sh
# build
docker build -f scanner-workers/Dockerfile -t vulnx-scanner-worker:local .

# run with hardened defaults (see docker-compose.yml for the full set)
docker run --rm --read-only --tmpfs /tmp/vulnx:rw,noexec,nosuid,size=512m \
  --cap-drop ALL --security-opt no-new-privileges --memory 1g --cpus 1 --pids-limit 256 \
  --env-file .env vulnx-scanner-worker:local
```

In Kubernetes use `infrastructure/deployment/worker.yaml` and the scanner egress
`NetworkPolicy`. Dedicated scanner nodes with taints are recommended for multi-tenant
production. Do not co-locate scanner workers with the API or database.
