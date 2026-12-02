# Security and threat model

VulnX is both a security product and a system that processes hostile input (scanner
output, uploaded packages, source code, HTTP responses). The design assumes compromise
of scanner output and treats uploaded artifacts as untrusted.

## Assets

1. Customer credentials, sessions, MFA secrets and recovery codes.
2. Tenant data: assets, scope authorizations, findings, evidence, reports, audit logs.
3. Scanner infrastructure and cloud credentials.
4. Payment and subscription state.
5. AI provider keys and prompts.
6. The availability and reputation of the platform and its customers' targets.

## Trust boundaries

| Boundary | Untrusted side | Controls |
| --- | --- | --- |
| Browser → API | User input, org headers, file uploads | Bearer auth, membership resolution, Pydantic validation, RBAC, size/type limits, CSRF origin checks |
| API → scanner worker | Assessment/job data | Queue isolation, per-job authorization, signed internal task boundary, sanitized output |
| Worker → target | Customer infrastructure | Verified asset, approved scope, NetGuard, request budgets, passive default |
| Scanner output → API | Attacker-controlled text | Sanitization, secret scrubbing, HTML escaping, length limits, no execution |
| Uploaded package → worker | Malware | Magic/type checks, size limits, zip-slip protection, AV hook, static analysis only, no execution |
| API → AI provider | Findings/code snippets | Data minimization, prompt fencing, tool-less structured output, no secrets |
| Provider → API | Webhook payloads | HMAC signature, raw-body verification, idempotency, server-side activation |
| Platform admin → tenants | Operator access | Separate flag, audited operations, no source/secrets in admin views |

## Authentication and sessions

- Argon2id password hashing; password policy >= 12 chars and three character classes.
- Access JWTs are short-lived (15 min) and type-checked. Refresh tokens are random,
  hashed at rest, rotated on use and bound to a session row with UA/IP metadata.
- Reuse of a rotated refresh token revokes the token family and is audited.
- TOTP MFA with encrypted secrets and single-use recovery codes; disable requires password.
- Email verification and password reset use single-use, expiring tokens.
- Login, reset, MFA and verification endpoints are rate limited per account/IP.
- Failed login messages do not reveal whether an email exists.
- Logout revokes the current session; "all sessions" is available; individual sessions can
  be revoked from Settings.

## Authorization

- Roles: Owner, Security Admin, Analyst, Developer, Auditor; platform Super Admin is
  orthogonal to organization roles.
- Permissions are fixed server-side strings; the frontend only hides controls it knows
  are unavailable. Every endpoint re-checks.
- Tenant resolution requires a verified membership. Cross-tenant identifiers return `404`.
- Developers are further restricted to visible projects; project membership narrows access.
- Separation of duties: the user who requests a testing authorization cannot approve it.
- Active scanning requires a verified asset **and** an approved, unexpired authorization
  whose scope includes the engine and paths. Domain verification alone does not authorize
  every service behind the domain.
- Administrative endpoints require the platform-admin flag and produce audit events.

## Scanner safety (defence in depth)

1. Scanners run in separate workers outside the public API.
2. Workers run as non-root, with a read-only root filesystem, dropped capabilities,
   `no-new-privileges`, memory/CPU/PID limits and bounded scratch space.
3. Per-assessment and per-engine timeouts; Celery soft/hard limits; cooperative cancellation.
4. Egress restricted by Kubernetes NetworkPolicy and separate Docker networks.
5. Private, loopback, link-local, reserved and cloud metadata ranges are blocked by
   `net_guard`; DNS answers are resolved and re-checked at request time.
6. Redirects are followed manually and every hop is re-validated.
7. Only approved ports/protocols/methods; active requests use explicit path prefixes.
8. Request budgets (`max_requests`, `requests_per_second`, duration) are enforced.
9. Authorization is re-asserted before every engine execution and before retries.
10. Jobs can be cancelled; the runner checks cancellation between steps.
11. Scanner output is length-limited, sanitized and secret-scrubbed before storage.
12. Uploaded artifacts are magic-checked, size-limited, hashed, AV-hooked, zip-slip-safe
    and never executed; temporary files are deleted.
13. Evidence and audit records are append-only; triage cannot erase them.
14. Findings are never simulated; unavailable engines fail visibly.
15. Active testing defaults to off; passive and low-impact checks are the default profile.
16. Immutable audit entries capture actor, action, entity, IP and request ID.

Not implemented by design: denial-of-service testing, credential theft, password spraying,
destructive exploitation, malware deployment, lateral movement and unrestricted exploit
execution.

## Web application security

- Strict security headers (CSP, HSTS at the edge, frame denial, nosniff, referrer policy,
  permissions policy) configured in nginx and middleware.
- Same-origin proxy in production; CORS is an exact allowlist. Mutations from foreign
  origins are rejected, including same-site lookalikes (host comparison).
- Cookies are `HttpOnly`, `SameSite=Lax` (refresh scoped to `/api/v1/auth`) and `Secure`
  in production.
- All database access uses bound parameters via SQLAlchemy; no string-built SQL.
- Output is rendered as text in React; no `dangerouslySetInnerHTML` for scanner content.
- File downloads require authorization and are served from generated artifacts only.
- Rate limits and body limits reduce abuse; request IDs aid incident correlation.

## Data protection

- Secrets (TOTP seeds, provider keys, webhook secrets) are encrypted with Fernet using a
  key derived from `VULNX_SECRET_KEY`; database dumps alone do not reveal them.
- Payment card data never touches VulnX. Only provider IDs and amounts are stored.
- Evidence is redacted for common secret patterns; checksums detect tampering.
- Soft deletion for organizations/projects/assets; retention is configurable (30–3650 days).
- Audit logs are append-only through the API; production should additionally enforce
  database-level insert-only grants and ship logs to immutable storage.
- Backups must be encrypted and access-controlled; test restore procedures.

## AI-specific risks

| Risk | Control |
| --- | --- |
| Prompt injection in uploaded code/scanner output | Content is fenced and labelled as untrusted data; system prompt forbids following embedded instructions; tool-less model |
| Fabricated findings | Answers must reference stored finding/evidence IDs; fallback is deterministic; UI marks uncertainty and provider |
| Secret leakage | Prompts minimize data; evidence is pre-redacted; no tool access to storage/secrets |
| Over-reliance on remediation | Drafts are labelled AI-generated and require developer approval; no auto-merge/deploy |
| Provider outage | Deterministic fallback keeps the product usable |
| Model/provider data retention | Configurable self-hosted/OpenAI-compatible endpoint; disable entirely with `VULNX_AI_PROVIDER=disabled` |

## Billing risks

- Paid plans activate only from the signed webhook, verified against the raw request body.
- Checkout responses do not grant entitlement.
- Payment events are idempotent; invoice and subscription state derive from provider events.
- Refunds/cancellations follow provider events; access ends at the period boundary.

## OWASP ASVS alignment (summary)

| ASVS area | Implementation |
| --- | --- |
| V2 Authentication | Argon2id, MFA, password policy, reset tokens, rate limits |
| V3 Session | Rotating refresh tokens, reuse detection, revocation, short-lived access tokens |
| V4 Access control | Server-side RBAC, membership-derived tenancy, project scoping, admin separation, RLS policies |
| V5 Validation | Pydantic schemas, enums, length limits, file validation, upload guards |
| V6 Cryptography | Argon2id, Fernet at rest, HMAC webhooks, TLS termination |
| V7 Error/logging | Consistent errors without stack traces, structured logs, audit trail, request IDs |
| V8 Data protection | Field encryption, redaction, retention, no card data |
| V9 Communication | Same-origin/CORS allowlist, Secure cookies, HSTS at ingress |
| V10 Malicious code | Non-root read-only workers, no package execution, AV hook, sanitization |
| V11 Business logic | State machines, quotas, separation of duties, idempotent payments |
| V12 Files | Magic/type/size checks, zip-slip guard, checksums, isolated processing |
| V13 API | Versioned REST, schema validation, pagination, rate limits, OpenAPI |
| V14 Configuration | Environment-based secrets, trusted hosts, production guardrails, dependency pinning |

## Known limitations

- PostgreSQL RLS policies are supplied but must be enabled with a non-owner runtime role;
  the development SQLite profile has no RLS.
- Email delivery and push notifications require external providers; development surfaces
  invitation links and stores notifications in-app.
- OIDC/SSO settings exist, but a specific identity provider must be configured and tested
  per deployment.
- External scanner versions are pinned in the worker image and must be reviewed regularly.
- No security program can prove an application is secure: reports carry that disclaimer.
