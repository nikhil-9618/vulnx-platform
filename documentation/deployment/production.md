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

## Vercel (web app only)

Vercel can build the web app from the same repository. The API stays on your own host.
`apps/web/vercel.json` holds the routing and header rules.

1. Import `nikhil-9618/vulnx-platform` in Vercel. The Vercel GitHub App needs access to
   that private repository.
2. Set these project settings (they also appear in `apps/web/vercel.json`):

   | Setting | Value |
   | --- | --- |
   | Framework Preset | `Vite` |
   | Root Directory | `apps/web` |
   | Install Command | `npm ci` |
   | Build Command | `npm run build` |
   | Output Directory | `dist` |
   | Node.js Version | `20.x` or newer |

3. Put the API on the same Vercel host. The web app calls `/api/v1/...` on its own origin, so
   the API must answer those paths there. A Python API does not run on a Vercel static
   build, so add it as a Vercel function or forward `/api` from a proxy in front of Vercel.
   Until you do, `/api/*` returns 404 and the app shows requests that fail.
4. Set the API environment: `VULNX_FRONTEND_URL` and `VULNX_CORS_ORIGINS` must contain the
   Vercel URL, for example `https://vulnx-platform.vercel.app`. The API checks the
   `Origin` header, so an exact origin is needed.
5. Set the API `VULNX_TRUSTED_HOSTS` to the hostname the API receives from the proxy.
6. Optional build variables: `VITE_SENTRY_DSN`, `VITE_SENTRY_ENVIRONMENT`,
   `VITE_SENTRY_TRACES_SAMPLE_RATE`. Do not put any other secret in a `VITE_` variable;
   Vite inlines them into the public bundle.

What `apps/web/vercel.json` does:

- Every path except `/api/...` goes to `/index.html`, so deep links work on a refresh.
  The `/((?!api/).*)` pattern skips `/api`, so API calls never get the app HTML.
- It has no `/api` rewrite. The API is expected on the same host. If you move the API to
  its own host later, add `{ "source": "/api/:path*", "destination": "https://your-api-host/api/:path*" }`
  as the first rewrite.
- It sends the same security headers as `infrastructure/docker/nginx.conf`: CSP,
  `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`
  and `Cross-Origin-Opener-Policy`.

Vercel adds HSTS on its own and cannot run the `/healthz` endpoint or the `/assets/`
cache rule from the nginx config.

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
