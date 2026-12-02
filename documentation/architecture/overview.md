# Architecture

## System context

```
                         ┌──────────────────────────┐
   Browser (React) ─────▶│  nginx / Ingress          │
   Flutter app ─────────▶│  TLS, CSP, static assets  │
                         └────────────┬─────────────┘
                                      │ /api/v1 (same origin)
                         ┌────────────▼─────────────┐
                         │ FastAPI API              │
                         │ auth · RBAC · tenancy    │
                         │ REST · SSE · OpenAPI     │
                         └───┬───────────┬──────────┘
                             │           │
             ┌───────────────▼──┐   ┌────▼────────────────┐
             │ PostgreSQL       │   │ Redis               │
             │ 40 tables + RLS  │   │ Celery broker/cache │
             └──────────────────┘   └────┬────────────────┘
                                          │ vulnx-scans
                                ┌─────────▼──────────────┐
                                │ Scanner workers         │
                                │ non-root, isolated      │
                                │ ZAP · Semgrep · OSV     │
                                │ Trivy · MobSF · HTTP    │
                                └─────────┬──────────────┘
                                          │ approved scope only
                                ┌─────────▼──────────────┐
                                │ Customer assets         │
                                │ (verified + authorized) │
                                └────────────────────────┘

Object storage (S3-compatible)  ← reports, evidence, uploads
Prometheus / Grafana / OTLP     ← metrics, traces, alerts
Razorpay webhook                ← verified subscription events
```

## Runtime profiles

| Profile | Database | Queue | Storage | Use |
| --- | --- | --- | --- | --- |
| Development | SQLite | inline thread pool | local directory | laptop, tests, demo |
| Test | temporary SQLite | synchronous | temporary directory | pytest |
| Production | PostgreSQL | Celery + Redis | S3-compatible + local staging | deployments |

Behaviour is selected with `VULNX_*` settings; no code forks between profiles. External
scanner engines are adapters over real binaries/APIs in every profile.

## Request lifecycle

1. **Security middleware** assigns a request ID, enforces body limits, trusted hosts,
   security headers and same-origin/cross-origin mutation checks, and writes structured logs.
2. **Authentication** validates a short-lived bearer access token (`typ=access`).
   Refresh tokens are stored hashed, rotated on use, and a reused token revokes the family.
3. **Organization resolution** (`get_org_context`) reads `X-Organization-Id` but trusts it
   only if a membership row exists for the authenticated user. The resolved membership
   role drives permission checks. For PostgreSQL, transaction-local
   `app.organization_id` / `app.user_id` settings are set for RLS.
4. **Permission check** (`require("findings:triage")`) maps the role to a fixed permission
   set. Platform administration is a separate boolean and never implied by an org role.
5. **Handler** validates input with Pydantic, scopes every query by `organization_id`
   (and project visibility for developers), writes domain changes and append-only audit
   events in one transaction, then commits.
6. **Response** uses consistent JSON errors `{error: {code, message, details, request_id}}`
   with pagination/filtering where applicable.

## Tenancy model

- `Organization` → memberships (`organization_members`) → role.
- Project membership narrows developer visibility further; owners/security admins see the org.
- Every tenant table carries `organization_id`; child tables derive tenancy through
  `finding_id`, `asset_id`, `project_id` or `authorization_id`.
- A client cannot select an arbitrary tenant: a foreign or missing organization returns
  `404` to avoid membership enumeration.
- RLS policies in `0002_row_level_security.py` cover tenant tables and child tables. They
  are enforced for a non-owner application role; platform administrators set a
  transaction-local bypass only inside `get_platform_admin`.

## Assessment pipeline

```
create assessment
  ├─ quota check (plan usage)
  ├─ engine compatibility check
  ├─ authorization check per engine
  │    ├─ verified asset
  │    ├─ approved + unexpired authorization
  │    └─ scope includes engine (and explicit paths for active)
  ├─ state = QUEUED or AUTHORIZATION_REQUIRED
  └─ enqueue (Celery or inline)

execute_assessment
  ├─ state RUNNING, per-engine ScanJob rows
  ├─ NetGuard validates URL, DNS answer, redirects, ports, methods, request budget
  ├─ adapter runs with timeout and cancellation checks
  ├─ raw output sanitized + secrets scrubbed
  ├─ findings normalized, fingerprinted, deduplicated, risk-scored
  ├─ evidence persisted (append-only, checksummed)
  ├─ progress events published (SSE + polling fallback)
  └─ state COMPLETED/FAILED/CANCELLED, notifications emitted
```

Findings retain the original scanner severity and CVSS where provided. Contextual
priority is a separate, explainable score (asset exposure, criticality, confidence,
data sensitivity, exploitability evidence) and is never labelled CVSS.

## AI design

- Classification is deterministic (rules + CWE mapping) with confidence and human-review
  flags; an LLM cannot override scanner facts.
- Deduplication uses a structural fingerprint (engine, rule, location shape, parameter),
  not title similarity. Similar findings are grouped in the UI but remain separate records.
- Assistant context is built from records the user can access. Untrusted scanner output
  and code are fenced and labelled as data. LLM calls are tool-less and must return
  structured JSON; failures fall back to a deterministic, evidence-grounded answer.
- Remediation drafts carry `ai_generated`, provider/model, and require explicit approval.
  Nothing is merged or deployed by VulnX.
- Offline evaluation (`ai-engine/evaluation`) reports precision, recall, F1, false-positive
  rate, duplicate quality and human acceptance.

## Data and files

40 tables cover identity, organizations, projects, assets/components, authorizations and
scopes, assessments/schedules/jobs, findings/fingerprints/events, evidence, remediations
and history, comments, reports, notifications/preferences, plans/subscriptions/payment
events/invoices/usage, audit logs, integrations/webhooks, AI analysis and risk history.

Artifacts and reports are content-addressed and stored under the configured storage
directory (or S3 adapter), with size/type/zip-slip/AV checks on upload and cleanup on
deletion. Evidence and audit rows are append-only by design; status changes never delete
them.

## Realtime

- `POST /api/v1/auth/sse-ticket` issues a single-use, 60-second SSE ticket bound to the user.
- `GET /api/v1/assessments/{id}/stream?ticket=...` streams progress/completion events.
- The web client falls back to polling if SSE is unavailable (proxies, mobile networks).

## Failure behaviour

- Missing scanner binary/API → job fails with `ScannerUnavailable`, an actionable message
  and an audited error. No simulated findings.
- AI provider outage → deterministic fallback; responses are marked `fallback: true`.
- Payment provider unconfigured → checkout returns an explanatory message; no entitlement
  change.
- Email unconfigured → invitations/notifications persist; development surfaces invite links.

## Scaling

- API is stateless; scale horizontally behind the ingress. Use managed PostgreSQL and Redis.
- Scanner workers scale independently, ideally on dedicated nodes with taints and egress policy.
- Keep assessments per worker bounded (`--max-tasks-per-child`), enforce timeouts and
  concurrency, and monitor queue depth and failure rate.
