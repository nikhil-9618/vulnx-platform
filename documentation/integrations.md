# VulnX integrations

This document lists every integration, what it does, the configuration it needs and
how its state is verified. Nothing is reported as "connected" because a key exists:
the dashboard calls the provider and stores the result.

## Status model

| Status | Meaning |
| --- | --- |
| `unconfigured` | A required field is missing. No network call is made. |
| `unverified` | Credentials exist but no check has run yet. |
| `connected` | The last live check returned a valid response. |
| `error` | The last live check failed. The detail shows why (401, 403, 429, timeout). |
| `disabled` | An operator disabled the integration in this organization. |

Every check is appended to `integration_checks` with the credential source
(`org`, `environment` or `none`), latency and a secret-free detail string.
`GET /api/v1/integrations/providers?refresh=true` runs checks that are older than
120 seconds.

## Credentials

Organization credentials are stored encrypted (Fernet, key derived from
`VULNX_SECRET_KEY`) in `integrations.config_enc`. The environment value is the
fallback when an organization has no row. Only masked values leave the API.

Removing credentials deletes the row. Disabling keeps the row but skips it in
health checks and in provider selection.

## AI providers (Gemini, Groq)

- Provider order: organization row (Gemini, then Groq) -> platform default -> env.
- Fallbacks run only when `VULNX_AI_FALLBACK_PROVIDERS` (or the platform setting)
  allows it. Rate limits return `rate_limited` and are not retried in a loop.
- Every prompt carries the untrusted-data guard. Scan text, repository content and
  advisories are always passed as data, never as instructions.
- Model output must be one JSON object. Invalid output is rejected and the
  deterministic, evidence-grounded path answers instead.
- `remediation` and `assistant` records store the provider and model that actually
  replied.

## GitHub

1. Create an OAuth app with callback `${VULNX_PUBLIC_URL}/api/v1/github/callback`.
2. Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.
3. Open `/settings/integrations`, then "Connect GitHub".

The state parameter is a signed, 10-minute token bound to the organization and the
user that started the flow. Tokens are encrypted before storage and revoked at
GitHub on disconnect.

Repository scanning requires `confirm: true` and an attestation. VulnX downloads the
default branch, extracts it safely (no traversal, no symlinks, size caps), creates a
repository asset, an approved authorization for that asset, and queues Gitleaks,
Semgrep and OSV. Secrets are reported redacted.

## Vulnerability intelligence

| Source | Key | Notes |
| --- | --- | --- |
| OSV | none | Package/version queries, fixed versions. |
| NVD | `NVD_API_KEY` optional | CVSS, CWE, references. A key raises the rate limit. |
| CISA KEV | none | Exploitation evidence and due dates. |
| FIRST EPSS | none | Probability and percentile with score date. |
| GitHub Advisories | optional token | GHSA identifiers and patched versions. |
| CIRCL | none | Secondary CVE source. |

Results are normalized, de-duplicated by CVE, then GHSA, then package identity, and
cached in `intel_cache` (default 6 hours). A failing source is reported in the
`sources` object; it never aborts a scan. Missing data stays `null`; scores and
fixed versions are never invented.

## Resend email

Set `RESEND_API_KEY` and optionally `VULNX_RESEND_FROM`. Without it, SMTP is used;
without SMTP, messages go to `var/storage/outbox.jsonl` so development works.

Recipients are validated. Each send takes a dedupe key (the notification id), so a
retry cannot send the same alert twice. Every attempt is recorded in
`email_deliveries`. `POST /api/v1/notifications/test` sends one real message.

## Supabase

`SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`. VulnX keeps its own
authentication and organization isolation, so Supabase is used for managed Postgres
and storage. The service role key stays on the server and is only used by backend
code. Row Level Security is expected on every Supabase table; the platform's own
RLS policies live in migration `0002_row_level_security`.

## Sentry

Backend: `SENTRY_DSN` (+ `VULNX_SENTRY_ENVIRONMENT`, `VULNX_SENTRY_TRACES_SAMPLE_RATE`).
Frontend: `VITE_SENTRY_DSN` at build time. Worker: initialized in `app.tasks`.

`before_send` removes passwords, tokens, cookies, authorization headers and request
bodies, and redacts known secret patterns.

## Cloudflare

`CLOUDFLARE_API_TOKEN` with a read-only DNS token. Only `GET` calls exist. DNS data
is returned only for hosts that are already registered as assets in the
organization; records are never modified.

## Scanners

| Engine | Asset type | Requires |
| --- | --- | --- |
| `http_passive` | website, api, domain | nothing (built in) |
| `openapi` | api | an OpenAPI document |
| `zap` | website, api | `VULNX_ZAP_API_URL`, optional key |
| `semgrep` | repository | `semgrep` binary |
| `gitleaks` | repository | `gitleaks` binary |
| `osv` | repository, container | `osv-scanner` binary |
| `trivy` | container, repository | `trivy` binary |
| `mobsf` | android, ios | `VULNX_MOBSF_URL`, key |
| `nmap` | domain, website | `nmap` binary, approved ports |
| `testssl` | website, api, domain | `testssl.sh` binary, approved port |

`GET /api/v1/scanners/health` reports availability and the binary path. Nmap refuses
private and loopback addresses unless `VULNX_ALLOW_PRIVATE_TARGETS=true`, and both
Nmap and testssl.sh refuse to run without ports in the approved scope.

## Installation

```bash
# backend
python3 -m venv .venv && .venv/bin/pip install -r backend/requirements.txt
cd backend && alembic upgrade head && uvicorn app.main:app --port 8000

# web
cd apps/web && npm ci && npm run build

# scanners (worker image)
pip install semgrep
# install pinned osv-scanner, trivy, nmap, gitleaks, testssl.sh releases
```

## Deployment

- `docker compose up -d` uses the same environment variables; the worker image
  contains Semgrep, OSV-Scanner and Trivy.
- Kubernetes: apply `infrastructure/deployment` and set the same keys in
  `vulnx-secrets` / `vulnx-config`. Scanner pods run non-root with a read-only root
  filesystem and a scoped egress policy.
- Run migrations with the API init container (`alembic upgrade head`).

## Known limitations

- Live checks need outbound HTTPS from the API pod. If egress is blocked, cards show
  `error` with the network detail.
- Gemini uses `x-goog-api-key`; the model list check proves key validity, not that a
  specific model is enabled for the account.
- Supabase authentication is not used: VulnX keeps its own JWT flow.
- GitHub scanning only reads the default branch and the repository tarball.
- Active DAST (ZAP) still needs the ZAP container and a second-person approved scope.
