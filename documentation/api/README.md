# API guide

Base path: `/api/v1`. Interactive OpenAPI: `/api/docs`; schema: `/api/openapi.json`.

## Authentication

```http
POST /api/v1/auth/register        → access_token, refresh cookie, verification token (dev)
POST /api/v1/auth/login           → access_token or MFA challenge
POST /api/v1/auth/mfa/verify      → access_token (challenge_token + TOTP/recovery code)
POST /api/v1/auth/refresh         → rotated access_token + new refresh cookie
POST /api/v1/auth/logout          → revokes current session (optionally all)
```

- Send `Authorization: Bearer <access_token>` on every request.
- Refresh tokens live in an `HttpOnly`, `SameSite=Lax` cookie scoped to `/api/v1/auth`,
  hashed at rest, rotated on every use. Reuse revokes the token family.
- Access tokens default to 15 minutes; refresh to 7 days.
- `POST /api/v1/auth/sse-ticket` returns a 60-second ticket for EventSource streams.

## Organization context

Send the active organization in `X-Organization-Id`. The server resolves it from verified
membership; a foreign ID returns `404`. Omitting it selects the user's default/first membership.

Roles: `owner`, `security_admin`, `analyst`, `developer`, `auditor`. Platform admin is a
separate flag (`is_platform_admin`) and grants only `/api/v1/admin/*`.

Permissions are explicit strings (`findings:triage`, `assets:verify`,
`authorizations:manage`, `reports:generate`, …). The current set is returned by
`GET /api/v1/auth/me` and enforced server-side.

## Response conventions

```json
{
  "items": [],
  "total": 0,
  "page": 1,
  "size": 25
}
```

List endpoints accept `page` (≥1), `size` (≤100), resource filters, `q`, `sort` and
`order` where documented. Errors:

```json
{
  "error": {
    "code": "authorization_required",
    "message": "No active testing authorization covers this engine...",
    "details": {"engine": "zap", "profile": "baseline"},
    "request_id": "..."
  }
}
```

`401` unauthenticated/expired · `403` permission or origin denied · `404` missing or
not visible in this tenant · `409` state conflict · `422` validation · `429` rate limited ·
`402` plan quota exceeded.

## Endpoint map

| Area | Endpoints |
| --- | --- |
| Auth | register, login, MFA challenge/verify/setup/enable/disable, refresh, logout, me, profile, verify email/resend, password forgot/reset/change, sessions list/revoke, SSE ticket |
| Organizations | list/create, current, update, members, invitations, invitation decision, accept invite |
| Projects | CRUD, archive/restore, members add/remove |
| Assets | list/create/detail/update/delete, verification start/confirm/manual/history, artifact upload/delete, components |
| Authorizations | list/get/create, approve/revoke decision |
| Assessments | list/create/detail/progress/delete(cancel), retry, start, SSE stream, scanners, schedules list/update/delete |
| Findings | list/stats/detail/update, events, comments, evidence, remediation generate/list/decision, risk history, similar, retest |
| AI | assistant, evaluation |
| Reports | list/create/detail/download |
| Notifications | list, unread count, read one/all, preferences get/put |
| Integrations | integrations CRUD/test, webhooks CRUD/test/deliveries |
| Billing | plans, subscription, checkout, payment verify, webhook, invoices, cancel |
| Audit | organization audit list |
| Analytics | dashboard, overview with filters |
| Graph | graph, relationships list/create/delete |
| Admin | overview, users, organizations, failed assessments, queues, feature flags, AI config/test, platform audit, cancel assessment |

## Assessment states

`PENDING → QUEUED → RUNNING → COMPLETED` with `AUTHORIZATION_REQUIRED`, `FAILED` and
`CANCELLED` branches. Creation returns the reason in `error_code`/`error_message` when a
scope is missing. `POST /assessments/{id}/start` re-checks authorization after approval.

## Streaming

1. `POST /api/v1/auth/sse-ticket` → `{ticket, expires_in}`.
2. `GET /api/v1/assessments/{id}/stream?ticket=...` with `Accept: text/event-stream`.
3. Events: `progress` (snapshot), `done`, heartbeat comments. Tickets are single-use and
   bound to the requesting user; assessment access is re-verified.

## Webhooks (outbound)

Configure an HTTPS URL and events (default `finding.critical`, `assessment.completed`).
Payloads are signed with an HMAC-SHA256 header derived from the webhook secret; deliveries
are recorded with status and can be retried. Only HTTPS endpoints are accepted, and
redirects are not followed blindly.

## Billing webhook (inbound)

`POST /api/v1/billing/webhook` verifies the Razorpay HMAC signature against the raw body
before processing. Frontend checkout success is never sufficient to activate a plan.
Payment events are stored idempotently; duplicate deliveries are ignored.

## Rate limits

Authentication, verification, password reset, upload and MFA endpoints are rate limited
per account/IP (Redis in production, in-process for development). `429` responses include
retry guidance; limits are configurable at the edge.

## Pagination and filtering examples

```http
GET /api/v1/findings?severity=critical,high&status=confirmed&open_only=true&sort=risk&order=desc
GET /api/v1/findings?asset_id=...&q=csp&page=2&size=50
GET /api/v1/analytics/overview?days=90&project_id=...&severity=high
GET /api/v1/audit?action=authorization&date_from=2026-01-01T00:00:00Z
```
