# Production deployment

## Prerequisites

- PostgreSQL 16 with encrypted storage and PITR backups
- Redis 7 (broker, rate limits) with persistence and authentication
- S3-compatible object storage (or a durable shared volume for staging only)
- Container registry and a Kubernetes cluster (or Docker Compose for a single-node pilot)
- TLS certificate and DNS for the web/API host
- Scanner hosts with egress controls (ZAP/MobSF endpoints as needed)
- Razorpay account and webhook secret if billing is enabled

## Build images

```bash
docker build -f backend/Dockerfile -t registry.example/vulnx-api:1.0.0 .
docker build -f apps/web/Dockerfile -t registry.example/vulnx-web:1.0.0 .
docker build -f scanner-workers/Dockerfile -t registry.example/vulnx-scanner-worker:1.0.0 .
docker push registry.example/vulnx-api:1.0.0
docker push registry.example/vulnx-web:1.0.0
docker push registry.example/vulnx-scanner-worker:1.0.0
```

Pin base images and scanner versions by digest/tag in production. Sign images and enable
admission control that rejects `latest` and privileged pods.

## Vercel web app with the API on Render

The web app is a static build, so Vercel serves it. The API is a Python service that needs
Postgres, Redis and scanner binaries, so it runs on Render. Vercel sends `/api/*` to Render
with a rewrite, and the browser keeps one origin.

| Part | Where it runs | File that defines it |
| --- | --- | --- |
| Web app | Vercel, root directory `apps/web` | `apps/web/vercel.json` |
| API, scan queue, scheduler | Render, one Docker web service | `render.yaml`, `scanner-workers/Dockerfile` |
| Database and queue | Postgres (Render Postgres 16 or Neon) and Render Key Value | `render.yaml` |

### 1. Create the Render stack

1. In Render, choose **New > Blueprint** and select `nikhil-9618/vulnx-platform`.
2. Render reads `render.yaml` and creates:

   | Resource | Type | What it does |
   | --- | --- | --- |
   | `vulnx-api-rw37` | Docker web service, free plan (0.1 CPU / 512 MB) | Runs the API, the Celery worker and Celery beat in one container, with artifacts at `/data/storage` and data in Postgres |
   | `vulnx-cache-rw37` | Key Value, free plan | Queue broker and cache, internal only |

   One container runs all three processes because they share one folder, and Render
   attaches a disk to one service only.

   The workspace has no payment method. Render allows one free Postgres per workspace, so
   you can put the database in this blueprint only when that slot is free. If another app
   holds it, use a free Postgres from another provider, such as Neon, and keep its
   connection string for the next step.

   `render.yaml` marks `VULNX_DATABASE_URL` as `sync: false`, so Render asks for it when the
   blueprint is created and keeps it as a secret. Paste the Postgres URL, for example
   `postgresql+psycopg://user:password@host/db?sslmode=require`; a plain `postgresql://`
   URL also works, because the app switches it to the psycopg 3 driver. `alembic upgrade
   head` creates the schema when the container starts.

   The API refuses to start in production when `VULNX_DATABASE_URL` points at SQLite, because
   that file lives on the container disk and loses every account and scan on each deploy or
   restart.
3. `render.yaml` already sets `VULNX_FRONTEND_URL` and
   `VULNX_CORS_ORIGINS` to `https://vulnx-platform.vercel.app`, the production domain of the
   Vercel project. If you use another domain, change both values, or the API returns 403 to
   an origin that is not listed.
4. The API answers on `https://vulnx-api-rw37.onrender.com`. If Render gives a different
   host, change it in three places: `apps/web/vercel.json` (first rewrite), and
   `VULNX_PUBLIC_URL` and `VULNX_TRUSTED_HOSTS` in `render.yaml`.
5. Check the deploy: `curl https://vulnx-api-rw37.onrender.com/healthz` must return `ok`, and
   `alembic upgrade head` runs at container start.

### 2. Create the Vercel project

1. Import `nikhil-9618/vulnx-platform` in Vercel. The Vercel GitHub App needs access to
   that private repository. The project `vulnx-platform` already exists in the
   `nikhil-9618` scope with these settings and the production domain
   `https://vulnx-platform.vercel.app`; only a deploy of `main` is missing.
2. Set these project settings (they also appear in `apps/web/vercel.json`):

   | Setting | Value |
   | --- | --- |
   | Framework Preset | `Vite` |
   | Root Directory | `apps/web` |
   | Install Command | `npm ci` |
   | Build Command | `npm run build` |
   | Output Directory | `dist` |
   | Node.js Version | `20.x` or newer |
3. Optional build variables: `VITE_SENTRY_DSN`, `VITE_SENTRY_ENVIRONMENT`,
   `VITE_SENTRY_TRACES_SAMPLE_RATE`. Do not put any other secret in a `VITE_` variable;
   Vite inlines them into the public bundle.

### What `apps/web/vercel.json` does

- `/api/:path*` goes to `https://vulnx-api-rw37.onrender.com/api/:path*`. The browser calls the
  Vercel host, so session cookies stay on one origin and no CORS preflight is needed.
- Every other path goes to `/index.html`, so deep links work on a refresh. The
  `/((?!api/).*)` pattern skips `/api`, so API calls never get the app HTML.
- It sends the same security headers as `infrastructure/docker/nginx.conf`: CSP,
  `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`
  and `Cross-Origin-Opener-Policy`. The CSP allows `connect-src 'self'`, which fits the
  same-origin `/api` rewrite.

Vercel adds HSTS on its own. It does not run `/healthz` or the `/assets/` cache rule from
the nginx config; Render owns the health check.

### Limits of this pair

The single Render service is a pilot shape. It runs scanners in the same container as the
public API, so a scan uses API CPU and memory, and egress is not restricted. For real
production use the Compose or Kubernetes sections below: they split the API from the
scanner worker and add egress policy, read-only filesystems and per-pod limits. Move to
object storage before you run more than one API replica, because artifacts are on the disk.

## Single-node pilot (Compose)

```bash
cp .env.example .env
# required: VULNX_SECRET_KEY, POSTGRES_PASSWORD, VULNX_PUBLIC_URL, VULNX_FRONTEND_URL
# optional: Razorpay, SMTP, AI provider, ZAP/MobSF endpoints
docker compose up -d --build
docker compose --profile observability up -d
docker compose logs -f api
```

The API container runs `alembic upgrade head` before starting. Compose publishes the web
app on `${WEB_PORT}` (default 8080) and keeps PostgreSQL/Redis on an internal network.
For a pilot, put a TLS-terminating reverse proxy in front and set
`VULNX_COOKIE_SECURE=true`, exact `VULNX_TRUSTED_HOSTS` and `VULNX_CORS_ORIGINS`.

## Kubernetes

```bash
# 1. create real secrets (do not apply the example values)
kubectl create namespace vulnx
kubectl -n vulnx create secret generic vulnx-secrets \
  --from-literal=VULNX_SECRET_KEY="$(openssl rand -hex 48)" \
  --from-literal=VULNX_DATABASE_URL="postgresql+psycopg://vulnx_app:...@postgres:5432/vulnx" \
  --from-literal=VULNX_REDIS_URL="redis://:...@redis:6379/0" \
  --from-literal=VULNX_RAZORPAY_KEY_ID="..." \
  --from-literal=VULNX_RAZORPAY_KEY_SECRET="..." \
  --from-literal=VULNX_RAZORPAY_WEBHOOK_SECRET="..."

# 2. review images and host in kustomization.yaml / ingress.yaml
kubectl apply -k infrastructure/deployment

# 3. run migrations as the owner role (the API init container also runs them)
kubectl -n vulnx run migrate --rm -it --image=registry.example/vulnx-api:1.0.0 \
  --restart=Never --env-from=configmap/vulnx-config --env-from=secret/vulnx-secrets \
  -- alembic upgrade head
```

The manifests enable the restricted Pod Security Standard, non-root users, read-only root
filesystems, dropped capabilities, seccomp, resource limits, liveness/readiness probes,
HPA, and ingress TLS. `networkpolicy.yaml` implements default-deny with explicit API,
web and scanner egress rules that exclude private, loopback, link-local and CGNAT ranges.

### PostgreSQL RLS

Create a non-owner runtime role and point `VULNX_DATABASE_URL` at it:

```sql
CREATE ROLE vulnx_app LOGIN PASSWORD '...';
GRANT USAGE ON SCHEMA public TO vulnx_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vulnx_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vulnx_app;
```

The owner runs migrations; the API uses `vulnx_app`. The API sets
`app.organization_id` transaction-locally for org routes and
`app.is_platform_admin` only for verified platform admins. Test that a connection without
tenant context sees no tenant rows.

## Configuration

| Variable | Production guidance |
| --- | --- |
| `VULNX_ENVIRONMENT` | `production` (disables auto table creation; enforces secret key) |
| `VULNX_SECRET_KEY` | 48+ random bytes from a secret manager; rotating it invalidates sessions and encrypted fields |
| `VULNX_COOKIE_SECURE` | `true` |
| `VULNX_PUBLIC_URL` / `VULNX_FRONTEND_URL` | Exact HTTPS origins |
| `VULNX_CORS_ORIGINS` | Exact HTTPS origins only; never `*` with credentials |
| `VULNX_TRUSTED_HOSTS` | Your hostnames only |
| `VULNX_ALLOW_PRIVATE_TARGETS` | `false`; never enable in production |
| `VULNX_QUEUE_MODE` | `celery` |
| `VULNX_STORAGE_DIR` | Durable volume; switch to S3 configuration for multi-replica API |
| `VULNX_PAYMENT_PROVIDER` | `razorpay` after keys and webhook are configured |

Secrets belong in a secret manager (Kubernetes Secret, AWS Secrets Manager, Vault), never
in images, Git or the frontend. Rotate provider keys and scanner API keys on a schedule.

## Payments

1. Create Razorpay API keys and a webhook secret.
2. Point the webhook at `https://your-host/api/v1/billing/webhook` with events
   `payment.captured`, `payment.failed`, `subscription.*`, `invoice.*`.
3. Enable `VULNX_PAYMENT_PROVIDER=razorpay`.
4. Verify a test payment end to end: checkout → provider → signed webhook → subscription
   update → invoice row. Frontend success alone must not change the plan.

## Email and push

Set SMTP host/user/password/from for verification, invitations, critical-finding alerts and
remediation reminders. If SMTP is absent, in-app notifications still persist and development
returns invitation links. Mobile push (FCM) requires project credentials and a registered
device token; the Flutter client provides the token exchange boundary.

## Observability

- Prometheus scrapes `/metrics`; alerts for API down, 5xx rate and p95 latency are included.
- Grafana provisioning ships an API dashboard; import additional dashboards as needed.
- Ship application logs (JSON-friendly, request IDs) to your log platform.
- Configure an OTLP collector for traces and set `VULNX_OTEL_EXPORTER_OTLP_ENDPOINT`.
- Monitor queue depth, assessment failure rate, scanner health, auth failures and 429s.
- Never log authorization headers, refresh tokens, MFA secrets or uploaded artifact content.

## Backups and recovery

- PostgreSQL: daily full + continuous WAL archiving, encrypted, cross-region, tested restores.
- Object storage: versioning and lifecycle policies for reports/artifacts.
- Redis: not a source of truth; losing it loses queued jobs. Re-drive queued assessments
  from the database after recovery.
- Document RPO/RTO; audit-log retention may require immutable storage beyond database backups.

## Scaling

- Scale API replicas horizontally; keep the app stateless (S3 for artifacts in multi-replica).
- Scale scanner workers separately on dedicated tainted nodes, with egress policy and
  per-pod resource caps. Cap `--max-tasks-per-child` and concurrency per node.
- Use a managed PostgreSQL with connection pooling (PgBouncer) at higher replica counts.
- Partition or archive findings/audit tables as data grows; add indexes based on query plans.

## Go-live checklist

- [ ] `VULNX_SECRET_KEY` set, backed up, not in Git
- [ ] Production DB and Redis reachable only over private networking/TLS
- [ ] Migrations applied; RLS role configured and tested
- [ ] HTTPS, HSTS, CSP, exact CORS and trusted hosts
- [ ] Scanner workers non-root, egress-restricted, metadata endpoint unreachable
- [ ] `VULNX_ALLOW_PRIVATE_TARGETS=false`
- [ ] SMTP, Razorpay and AI keys configured or features deliberately disabled
- [ ] Backups and restore tested; retention configured
- [ ] Alerts routed to on-call; dashboards reviewed
- [ ] Admin accounts use MFA; platform-admin access reviewed
- [ ] Incident response contacts and abuse-reporting channel published
- [ ] Legal review of authorization attestation, terms and privacy policy completed

## Rollback

Deploy the previous image tag; database migrations are forward-only by convention. If a
migration must be reverted, take a backup, run `alembic downgrade <revision>` in a
maintenance window, and redeploy the matching application version. Never downgrade past a
revision that dropped data.
