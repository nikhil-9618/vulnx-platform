# VulnX

**Find vulnerabilities. Understand risks. Fix them before attackers do.**

VulnX is an AI-powered application security testing platform for websites, APIs,
mobile apps, source code and software supply chains. It is a commercial, multi-tenant
SaaS codebase with a React web client, a FastAPI/PostgreSQL backend, isolated scanner
workers, a Flutter management client, billing, reporting, administration and
observability.

![status](https://img.shields.io/badge/backend-tested-brightgreen) ![status](https://img.shields.io/badge/web-builds-brightgreen) ![status](https://img.shields.io/badge/mobile-source_only-orange)

> A completed assessment does not guarantee that an application is secure. VulnX
> reports only the checks that actually ran, against assets you have proven you are
> authorized to test.

---

## What is included

| Area | Implementation |
| --- | --- |
| Web app | React 18 + TypeScript + Vite + Tailwind, accessible shadcn-style components, TanStack Query, React Hook Form + Zod, Recharts, Lucide. 24 routes, dark enterprise UI |
| Mobile app | Flutter / Dart source: Material 3, Riverpod, GoRouter, Dio, secure storage, 18 screens. Management client only |
| API | FastAPI, Pydantic v2, SQLAlchemy 2, 134 routes under `/api/v1`, OpenAPI at `/api/docs` |
| Data | PostgreSQL models for 40 tables, Alembic migrations, PostgreSQL RLS policy migration, SQLite development profile |
| Scanners | ZAP, Semgrep, OSV-Scanner, Trivy, MobSF, OpenAPI and a built-in passive HTTP/TLS scanner |
| AI | Classification, structural deduplication, contextual risk, grounded assistant, remediation advisor, offline evaluation; works without an LLM provider |
| Security | Argon2id, rotating refresh tokens with reuse detection, TOTP MFA, RBAC (7 roles), tenant isolation, append-only evidence/audit, rate limiting, SSRF guard, upload validation |
| Billing | Razorpay adapter, plans, quotas, invoices, signed webhook activation only |
| Ops | Docker Compose, hardened scanner image, Kubernetes manifests + NetworkPolicies, GitHub Actions, Prometheus/Grafana, OpenTelemetry-ready config |

## Repository layout

```
apps/web                 React web client
apps/mobile              Flutter management client (source)
backend/app               FastAPI application
backend/migrations        Alembic migrations (schema + PostgreSQL RLS)
backend/tests             Security, tenancy, pipeline, scanner, billing, AI tests
scanner-workers           Hardened Celery scanner worker image
ai-engine                 Evaluation dataset and offline harness
infrastructure            Docker/nginx, Kubernetes, monitoring
documentation             Architecture, API, setup, security, deployment
scripts                   Demo seed and operational helpers
.github/workflows         CI
```

## Quick start (development, no Docker)

Requirements: Python 3.12, Node.js 22.

```bash
# 1. Backend — SQLite + inline scan executor, no external services required
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt -r backend/requirements-dev.txt
cd backend
VULNX_SECRET_KEY=dev-only-change-me ../.venv/bin/alembic upgrade head
VULNX_SECRET_KEY=dev-only-change-me ../.venv/bin/uvicorn app.main:app --reload --port 8000
```

The development profile creates missing tables on startup and seeds plans and
feature flags. API docs: <http://localhost:8000/api/docs>, health:
<http://localhost:8000/healthz>.

```bash
# 2. Web client (separate terminal)
cd apps/web
npm ci
npm run dev          # http://localhost:3000, proxies /api to :8000
```

```bash
# 3. Create a real end-to-end demo workspace (optional)
#    Backend must run with the private-target escape hatch enabled:
cd backend
VULNX_SECRET_KEY=dev-only-change-me \
VULNX_ALLOW_PRIVATE_TARGETS=true \
VULNX_SCANNER_ALLOWED_PORTS=80,443,8099 \
VULNX_QUEUE_MODE=inline \
../.venv/bin/uvicorn app.main:app --port 8000
# in another terminal:
../.venv/bin/python scripts/seed_demo.py --api http://127.0.0.1:8000
```

The seed script registers two real users, verifies a local demo asset over HTTP,
records a second-party approved authorization, runs the built-in passive scanner and
generates a PDF report. It prints the demo credentials.

```bash
# 4. Tests
cd backend && ../.venv/bin/python -m pytest -q

# 5. Production bundle
cd apps/web && npm run build
```

## Docker Compose

```bash
cp .env.example .env
# set VULNX_SECRET_KEY, POSTGRES_PASSWORD, and any provider keys
docker compose up --build
```

Web: <http://localhost:8080>. Observability stack: `docker compose --profile observability up`.
Scanner sidecars (ZAP, MobSF): `docker compose --profile scanners up`.

Compose uses PostgreSQL 16, Redis 7, a Celery worker, a hardened scanner worker,
Alembic migrations on API start, and the web bundle behind nginx. See
[deployment](documentation/deployment/production.md) for production requirements.

## Security posture

- **Tenant isolation**: organization access is derived from verified membership, never
  from a client-supplied organization ID. PostgreSQL RLS policies are provided as
  defence in depth for a non-owner runtime role.
- **Scanner safety**: workers are non-root, read-only, capability-free and resource
  limited; private/loopback/metadata IPs are blocked, redirects and DNS are re-checked,
  ports/protocols and request budgets are scoped, output is sanitized, artifacts are
  cleaned up and jobs are cancellable.
- **Authorization**: active testing requires a verified asset and an approved scope.
  The requester cannot approve their own authorization (separation of duties).
- **Billing**: paid plans activate only from a signed server-side webhook. No card
  data is stored.
- **AI**: tool-less structured output, evidence-grounded answers, prompt-injection
  fencing for uploaded code/scanner text, and a deterministic fallback when no
  provider is available.

Read the [threat model](documentation/security/threat-model.md) before deploying.

## Scanner prerequisites

The built-in `http_passive` engine works out of the box. External engines invoke real
binaries or APIs and fail with an actionable error when absent — they never fabricate
findings.

| Engine | Requirement |
| --- | --- |
| `zap` | `VULNX_ZAP_API_URL` + key, ZAP daemon reachable from workers |
| `semgrep` | `semgrep` binary on worker PATH |
| `osv` | `osv-scanner` binary on worker PATH |
| `trivy` | `trivy` binary on worker PATH |
| `mobsf` | `VULNX_MOBSF_URL` + `VULNX_MOBSF_API_KEY` |
| `openapi` | Reachable OpenAPI/Swagger document (passive parser) |

## Verification status

Tested in this repository's development environment:

- backend test suite (security primitives, auth/RBAC/tenancy, assessment pipeline,
  scanners, billing webhook, AI evaluation)
- Alembic migrations from empty database to head on SQLite
- production web build (`tsc --noEmit && vite build`)

Not executed here (documented, requires additional infrastructure):

- PostgreSQL migration/RLS execution (no PostgreSQL server in the dev sandbox)
- Docker image builds and Compose/Kubernetes deployment
- ZAP/Semgrep/OSV/Trivy/MobSF end-to-end runs (binaries/APIs not installed)
- Flutter build/run (Flutter SDK not installed)
- live Razorpay checkout and webhook delivery
- a real external LLM provider (deterministic fallback and contract tests only)

See [verification](documentation/setup/verification.md) for the exact commands.

## Documentation

- [Architecture](documentation/architecture/overview.md)
- [API guide](documentation/api/README.md)
- [Local setup](documentation/setup/local.md)
- [Security & threat model](documentation/security/threat-model.md)
- [Production deployment](documentation/deployment/production.md)

VulnX is proprietary commercial software. No license is granted for redistribution.
