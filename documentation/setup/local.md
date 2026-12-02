# Local setup

## Prerequisites

- Python 3.12
- Node.js 22 + npm
- Optional: PostgreSQL 16, Redis 7, Docker, Flutter 3.x
- Optional scanner binaries: `semgrep`, `osv-scanner`, `trivy`; ZAP and MobSF APIs

The default development profile needs none of the optional services: SQLite, an inline
thread executor and the built-in passive HTTP scanner are enough to exercise the full
product.

## Backend

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt -r backend/requirements-dev.txt
cd backend
cp ../.env.example ../.env        # optional; defaults work for SQLite development
VULNX_SECRET_KEY=dev-only-change-me ../.venv/bin/alembic upgrade head
VULNX_SECRET_KEY=dev-only-change-me ../.venv/bin/uvicorn app.main:app --reload --port 8000
```

- API docs <http://localhost:8000/api/docs>
- Health <http://localhost:8000/healthz>
- Metrics <http://localhost:8000/metrics>

`auto_create_tables` is enabled outside production, so a fresh database also works
without running migrations. Use Alembic for anything shared or production-like.

### Configuration

All settings use the `VULNX_` prefix and can live in `.env` at the repository root or
`backend/.env`. See `.env.example` for the full list. Important development settings:

| Variable | Default | Notes |
| --- | --- | --- |
| `VULNX_SECRET_KEY` | random per boot | Required in production; random means tokens die on restart |
| `VULNX_DATABASE_URL` | `sqlite:///vulnx.db` | Use `postgresql+psycopg://…` for Postgres |
| `VULNX_QUEUE_MODE` | `inline` | Use `celery` with Redis for real workers |
| `VULNX_ALLOW_PRIVATE_TARGETS` | `false` | Only for the intentional local demo target |
| `VULNX_SCANNER_ALLOWED_PORTS` | `80,443` | Add the demo port (e.g. `8099`) for the seed script |
| `VULNX_COOKIE_SECURE` | `false` | Must be `true` behind HTTPS |
| `VULNX_CORS_ORIGINS` | local web origins | Comma-separated exact origins |

Generate a production secret with `openssl rand -hex 48`. Never commit `.env`.

### Migrations

```bash
cd backend
../.venv/bin/alembic upgrade head
../.venv/bin/alembic downgrade -1     # roll back one revision
../.venv/bin/alembic current
```

`0001` creates the full schema. `0002` adds PostgreSQL RLS policies and is a no-op on
SQLite. To enforce RLS in PostgreSQL, run migrations as the table owner and connect the
API as a separate non-owner role:

```sql
CREATE ROLE vulnx_app LOGIN PASSWORD 'strong-password';
GRANT USAGE ON SCHEMA public TO vulnx_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vulnx_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vulnx_app;
-- API connects as vulnx_app; migrations run as vulnx (owner).
```

The API sets `app.organization_id` transaction-locally on every org-scoped request.
Platform-admin endpoints set `app.is_platform_admin` only after the platform-admin check.
Verify with `SET ROLE vulnx_app; SELECT * FROM findings;` — without tenant context you
should see no rows.

### Tests

```bash
cd backend
../.venv/bin/python -m pytest -q
```

`tests/conftest.py` configures a temporary SQLite database, enables the private-target
escape hatch for a local intentional target, uses the inline executor, disables AI
providers and isolates storage. Tests cover security primitives, auth/RBAC/tenancy,
the complete passive assessment pipeline, scanner adapters, billing webhooks, AI
grounding/evaluation and report generation.

### Demo data

```bash
# Start the API with:
VULNX_ALLOW_PRIVATE_TARGETS=true VULNX_SCANNER_ALLOWED_PORTS=80,443,8099 \
VULNX_QUEUE_MODE=inline VULNX_SECRET_KEY=dev-only-change-me \
../.venv/bin/uvicorn app.main:app --port 8000

# In another terminal:
../.venv/bin/python scripts/seed_demo.py --api http://127.0.0.1:8000
```

The script creates real users, a real verified asset, a second-party approved
authorization, a real passive scan against an intentionally misconfigured local site,
and a real PDF report. It prints login credentials.

## Web client

```bash
cd apps/web
npm ci
npm run dev      # http://localhost:3000; /api proxied to 127.0.0.1:8000
npm run build    # tsc --noEmit && vite build
npm run typecheck
```

To point the proxy at another API, edit `server.proxy` in `apps/web/vite.config.ts`.
Browser requests are same-origin via the proxy, so cookies and CSRF origin checks work
without CORS in development.

## External scanners

```bash
# SAST
python -m pip install semgrep==1.95.0
# SCA
# download osv-scanner from https://github.com/google/osv-scanner/releases
# container
# install trivy from https://github.com/aquasecurity/trivy/releases

# ZAP daemon (Docker)
docker run --rm -p 8080:8080 zaproxy/zap-stable zap.sh -daemon -host 0.0.0.0 -port 8080 \
  -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true -config api.key=change-me
export VULNX_ZAP_API_URL=http://127.0.0.1:8080 VULNX_ZAP_API_KEY=change-me

# MobSF (Docker)
docker run --rm -p 8000:8000 -e MOBSF_API_KEY=change-me opensecurity/mobile-security-framework-mobsf
export VULNX_MOBSF_URL=http://127.0.0.1:8000 VULNX_MOBSF_API_KEY=change-me
```

Workers locate binaries on `PATH`. When a binary is missing, the job fails with an
actionable message rather than producing empty or fake results.

## Payments (optional)

```bash
export VULNX_PAYMENT_PROVIDER=razorpay
export VULNX_RAZORPAY_KEY_ID=rzp_test_...
export VULNX_RAZORPAY_KEY_SECRET=...
export VULNX_RAZORPAY_WEBHOOK_SECRET=...
```

Configure the Razorpay webhook to `https://your-host/api/v1/billing/webhook` with the
same secret. Local testing requires a public tunnel; activation is verified from the
signed webhook, never from the browser.

## AI provider (optional)

```bash
export VULNX_AI_PROVIDER=openai_compatible
export VULNX_AI_BASE_URL=https://api.openai.com/v1
export VULNX_AI_API_KEY=...
export VULNX_AI_MODEL=gpt-4o-mini
```

Without these, every AI feature uses the deterministic, evidence-grounded fallback and
marks responses with `fallback: true` and `provider: "deterministic"`. Platform admins
can also configure the provider at runtime under Admin → Flags & AI (stored encrypted).

## Flutter client

```bash
cd apps/mobile
flutter pub get
flutter run --dart-define=API_BASE_URL=http://10.0.2.2:8000/api/v1
```

Android emulators reach the host at `10.0.2.2`; iOS simulators use `127.0.0.1`. Use HTTPS
and a real host for devices. The mobile app is a management client: it can monitor
assessments, triage findings, view reports and switch organizations, but it does not
run scans.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `Origin not allowed` (403) on mutations | Use the same origin (Vite proxy) or add the exact origin to `VULNX_CORS_ORIGINS` |
| Login works but `/auth/me` 404s | No organization membership; register a workspace or accept an invite |
| Assessment stuck in `AUTHORIZATION_REQUIRED` | Verify the asset and approve a scope covering the engine; approve as a different user |
| `ScannerUnavailable` | Install the binary or configure the API URL; see engine catalog |
| `asset_not_verified` | Complete verification; private demo targets require the explicit development flag |
| Cookies not set behind HTTPS proxy | Set `VULNX_COOKIE_SECURE=true` and ensure `X-Forwarded-Proto` is forwarded |
| Seed fails with port 8099 | Add `8099` to `VULNX_SCANNER_ALLOWED_PORTS` and enable private targets |
