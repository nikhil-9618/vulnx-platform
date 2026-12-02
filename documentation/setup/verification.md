# Verification record

This page records what was actually executed for this repository and what requires
additional infrastructure. It is intentionally specific; do not treat unchecked items as
verified.

## Executed successfully

### Backend test suite

```bash
cd backend
../.venv/bin/python -m pytest -q
# ........................................ [100%]
# 40 passed
```

Coverage includes:

- password hashing, JWT type separation, TOTP/recovery codes, Fernet encryption
- registration/login/refresh rotation and refresh-reuse revocation
- RBAC matrix and cross-tenant isolation (foreign organization IDs return 404)
- asset verification against a local HTTP well-known file
- authorization separation of duties and scope enforcement
- full assessment pipeline: create → authorization → passive scan → findings →
  deduplication → risk → remediation → report
- scanner adapters with unavailable-engine failure behaviour
- billing webhook signature verification and idempotent activation
- AI assistant grounding, prompt-injection fencing, evaluation metrics

### Migrations

```bash
cd backend
VULNX_DATABASE_URL=sqlite:///.../migration_gen.db alembic upgrade head
# Running upgrade -> 42aefdeeec8d (initial schema)
# Running upgrade 42aefdeeec8d -> 0002_row_level_security
# 41 tables including alembic_version
```

The PostgreSQL RLS revision is a no-op on SQLite; it was not executed against a live
PostgreSQL server in this environment.

### Web client

```bash
cd apps/web
npm ci
npm run build
# tsc --noEmit && vite build
# 2142 modules transformed; built successfully
```

The production bundle was generated into `apps/web/dist`. TypeScript runs in strict mode.

### API surface

The FastAPI app starts and registers 134 routes. OpenAPI is served at `/api/docs` and
`/api/openapi.json`; `/healthz` and `/metrics` respond.

## Not executed here

These require services or SDKs that were not available in the development sandbox:

| Item | Why | What to run |
| --- | --- | --- |
| PostgreSQL migration + RLS | no PostgreSQL server | `alembic upgrade head`, then test with a non-owner role |
| Docker image builds | no Docker daemon | `docker build -f …` for API, web and scanner worker |
| Compose / Kubernetes deploy | no cluster | `docker compose up --build`, `kubectl apply -k` |
| ZAP baseline | no ZAP daemon | configure `VULNX_ZAP_API_URL`, run a baseline assessment |
| Semgrep / OSV / Trivy | binaries not installed | install on worker hosts, run SAST/SCA/container scans |
| MobSF analysis | no MobSF API | upload APK under an authorized mobile asset |
| Flutter build | no Flutter SDK | `flutter pub get && flutter run` |
| Razorpay checkout + webhook | no test account/keys | configure keys, make a test payment |
| External LLM provider | no API key | configure provider or use fallback |
| SMTP/push delivery | no mail/FCM credentials | configure providers and verify delivery |

## Safety verification

The assessment pipeline tests use a local intentional test target and assert that:

- scanning is refused without a verified asset
- scanning is refused without an approved authorization
- a requester cannot approve their own authorization
- private/loopback targets are blocked unless the explicit development flag is set
- unavailable engines produce a failed job with an actionable error, never findings
- evidence and audit records survive status changes
- cross-tenant access is denied even with a forged `X-Organization-Id`

## Reproduce

```bash
cd backend && ../.venv/bin/python -m pytest -q
cd apps/web && npm run build
cd backend && VULNX_DATABASE_URL=sqlite:///$(pwd)/var/verify.db alembic upgrade head
```
