"""Pydantic request/response schemas for the public API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.constants import (
    AssessmentProfile,
    AssetType,
    Criticality,
    Environment,
    FindingStatus,
    ScanEngine,
    Severity,
)

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    size: int


# --------------------------------------------------------------------------- auth
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(min_length=2, max_length=120)
    organization_name: str | None = Field(default=None, max_length=120)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, max_length=12)


class MembershipOut(BaseModel):
    organization_id: str
    organization_name: str
    organization_slug: str
    role: str
    plan_code: str


class UserOut(ORMModel):
    id: str
    email: EmailStr
    full_name: str
    job_title: str | None = None
    is_email_verified: bool
    is_platform_admin: bool
    mfa_enabled: bool
    created_at: datetime


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]
    permissions: list[str]


class TokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    refresh_token: str
    user: UserOut
    memberships: list[MembershipOut]
    # Only populated outside production to make local verification flows usable.
    verification_token: str | None = None


class MfaChallengeOut(BaseModel):
    mfa_required: Literal[True] = True
    challenge_token: str


class MfaVerifyIn(BaseModel):
    challenge_token: str
    code: str = Field(min_length=6, max_length=12)


class RefreshIn(BaseModel):
    # Browser clients rely on the HttpOnly session cookie and post an empty body;
    # native clients send the token explicitly.
    refresh_token: str | None = Field(default=None, max_length=200)


class LogoutIn(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=200)
    all_sessions: bool = False


class SessionOut(BaseModel):
    id: str
    user_agent: str | None
    ip_address: str | None
    created_at: datetime
    expires_at: datetime
    current: bool = False


class VerifyEmailIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


class EmailOnlyIn(BaseModel):
    email: EmailStr


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    new_password: str = Field(min_length=12, max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)


class MfaSetupOut(BaseModel):
    secret: str
    otpauth_uri: str
    recovery_codes: list[str]


class MfaEnableIn(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class MfaDisableIn(BaseModel):
    password: str
    code: str | None = None


class ProfileUpdateIn(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    job_title: str | None = Field(default=None, max_length=120)


# --------------------------------------------------------------------------- orgs
class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str | None = Field(default=None, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    data_retention_days: int | None = Field(default=None, ge=30, le=3650)


class OrganizationOut(BaseModel):
    id: str
    name: str
    slug: str
    plan_code: str
    role: str
    member_count: int = 0
    created_at: datetime


class MemberOut(BaseModel):
    id: str
    user_id: str
    email: EmailStr
    full_name: str
    role: str
    created_at: datetime


class InviteIn(BaseModel):
    email: EmailStr
    role: str = Field(default="developer")
    project_id: str | None = None


class InvitationOut(BaseModel):
    id: str
    email: EmailStr
    role: str
    expires_at: datetime
    accept_url: str | None = None


class InvitationAcceptIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


class MemberRoleIn(BaseModel):
    role: str


# --------------------------------------------------------------------------- projects
class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    key: str = Field(min_length=2, max_length=16, pattern=r"^[A-Z][A-Z0-9_-]*$")
    description: str | None = Field(default=None, max_length=2000)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    archived: bool | None = None


class ProjectOut(BaseModel):
    id: str
    name: str
    key: str
    description: str | None
    archived_at: datetime | None
    created_at: datetime
    asset_count: int = 0
    assessment_count: int = 0
    open_findings: int = 0
    critical_findings: int = 0


class ProjectMemberOut(BaseModel):
    id: str
    user_id: str
    email: EmailStr
    full_name: str
    role: str


class ProjectMemberIn(BaseModel):
    user_id: str
    role: str = "developer"


# --------------------------------------------------------------------------- assets
class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    type: AssetType
    identifier: str = Field(min_length=3, max_length=2048)
    project_id: str | None = None
    environment: Environment = Environment.PRODUCTION
    criticality: Criticality = Criticality.MEDIUM
    data_classification: Literal["public", "internal", "confidential", "restricted"] = "internal"
    tags: list[str] = Field(default_factory=list, max_length=20)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    project_id: str | None = None
    environment: Environment | None = None
    criticality: Criticality | None = None
    data_classification: Literal["public", "internal", "confidential", "restricted"] | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    metadata: dict[str, Any] | None = None


class AssetOut(BaseModel):
    id: str
    name: str
    type: str
    identifier: str
    project_id: str | None
    project_name: str | None = None
    environment: str
    criticality: str
    verification_status: str
    verified_at: datetime | None
    data_classification: str
    tags: list[str]
    metadata: dict[str, Any]
    created_at: datetime
    open_findings: int = 0
    critical_findings: int = 0
    assessment_count: int = 0


class VerificationStartOut(BaseModel):
    method: str
    token: str
    instructions: str


class VerificationConfirmIn(BaseModel):
    method: Literal["dns_txt", "http_file", "manual"] = "dns_txt"


class ManualVerificationIn(BaseModel):
    note: str = Field(min_length=10, max_length=1000)


class AssetVerificationOut(BaseModel):
    id: str
    method: str
    status: str
    evidence: dict[str, Any]
    created_at: datetime


class ScopeIn(BaseModel):
    kind: Literal["path_prefix", "port", "method", "engine", "host"]
    value: str = Field(min_length=1, max_length=512)


class AuthorizationCreate(BaseModel):
    asset_id: str
    profile: AssessmentProfile = AssessmentProfile.PASSIVE
    attestation: str = Field(min_length=20, max_length=2000)
    expires_in_days: int = Field(default=30, ge=1, le=365)
    scopes: list[ScopeIn] = Field(default_factory=list)
    limits: dict[str, Any] = Field(default_factory=dict)


class AuthorizationDecisionIn(BaseModel):
    approve: bool
    note: str | None = Field(default=None, max_length=1000)


class AuthorizationOut(BaseModel):
    id: str
    asset_id: str
    asset_name: str | None = None
    status: str
    profile: str
    attestation: str
    requested_by: str
    approved_by: str | None
    expires_at: datetime | None
    created_at: datetime
    scopes: list[ScopeIn] = Field(default_factory=list)
    limits: dict[str, Any] = Field(default_factory=dict)


class AssetComponentOut(ORMModel):
    id: str
    name: str
    version: str | None
    ecosystem: str | None
    purl: str | None
    license: str | None
    is_direct: bool


# --------------------------------------------------------------------------- assessments
class ScheduleIn(BaseModel):
    interval_hours: int = Field(default=168, ge=1, le=8760)


class AssessmentCreate(BaseModel):
    asset_id: str
    name: str | None = Field(default=None, max_length=160)
    profile: AssessmentProfile = AssessmentProfile.PASSIVE
    engines: list[ScanEngine] = Field(default_factory=list)
    project_id: str | None = None
    schedule: ScheduleIn | None = None
    authorization_id: str | None = None


class ScanJobOut(ORMModel):
    id: str
    engine: str
    state: str
    progress: int
    attempt: int
    error_code: str | None
    error_message: str | None
    stats: dict[str, Any]
    started_at: datetime | None
    finished_at: datetime | None


class AssessmentOut(BaseModel):
    id: str
    name: str
    asset_id: str
    asset_name: str | None = None
    project_id: str | None
    project_name: str | None = None
    profile: str
    engines: list[str]
    state: str
    progress: int
    attempt: int
    error_code: str | None
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    queued_at: datetime | None
    summary: dict[str, Any]
    finding_counts: dict[str, int] = Field(default_factory=dict)
    jobs: list[ScanJobOut] = Field(default_factory=list)


class SseTicketOut(BaseModel):
    ticket: str
    expires_in: int = 60


# --------------------------------------------------------------------------- findings
class FindingOut(BaseModel):
    id: str
    title: str
    description: str
    category: str
    engine: str
    severity: str
    original_severity: str | None
    confidence: float
    cwe_id: str | None
    owasp_category: str | None
    cvss_score: float | None
    cvss_vector: str | None
    location: str | None
    line_start: int | None
    line_end: int | None
    parameter: str | None
    evidence_summary: str | None
    remediation_hint: str | None
    status: str
    risk_score: float
    risk_priority: str
    risk_explanation: str | None
    assigned_to: str | None
    assignee_name: str | None = None
    due_date: datetime | None
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    created_at: datetime
    asset_id: str
    asset_name: str | None = None
    asset_type: str | None = None
    project_id: str | None
    project_name: str | None = None
    assessment_id: str | None
    metadata: dict[str, Any] = Field(default_factory=dict)


class FindingUpdate(BaseModel):
    status: FindingStatus | None = None
    severity: Severity | None = None
    assigned_to: str | None = None
    due_date: datetime | None = None
    note: str | None = Field(default=None, max_length=4000)


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class CommentOut(BaseModel):
    id: str
    author_id: str
    author_name: str
    body: str
    created_at: datetime


class EvidenceIn(BaseModel):
    kind: Literal["http_request", "http_response", "tool_output", "code_snippet", "attachment_note"]
    content: str = Field(min_length=1, max_length=200_000)


class EvidenceOut(BaseModel):
    id: str
    kind: str
    content: str
    checksum: str
    redacted: bool
    created_at: datetime


class FindingEventOut(BaseModel):
    id: str
    event_type: str
    actor_id: str | None
    actor_name: str | None = None
    from_value: str | None
    to_value: str | None
    note: str | None
    created_at: datetime


class RemediationGenerateIn(BaseModel):
    additional_context: str | None = Field(default=None, max_length=2000)


class RemediationOut(ORMModel):
    id: str
    finding_id: str
    root_cause: str
    guidance: str
    code_example: str | None
    regression_tests: str | None
    checklist: list[str]
    status: str
    ai_generated: bool
    provider: str | None
    model: str | None
    created_by: str
    approved_by: str | None
    approved_at: datetime | None
    created_at: datetime


class RemediationDecisionIn(BaseModel):
    approve: bool
    note: str | None = Field(default=None, max_length=2000)


class RiskOut(BaseModel):
    contextual_score: float
    priority: str
    factors: dict[str, Any]
    explanation: str
    calculated_at: datetime


# --------------------------------------------------------------------------- AI
class AssistantIn(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    project_id: str | None = None
    asset_id: str | None = None
    assessment_id: str | None = None
    finding_id: str | None = None


class AssistantOut(BaseModel):
    answer: str
    evidence_refs: list[str]
    suggested_actions: list[str]
    confidence: float
    grounded: bool
    provider: str
    model: str | None
    fallback: bool
    latency_ms: int
    uncertainty: str | None = None


class AiEvalOut(BaseModel):
    dataset_size: int
    classification: dict[str, float]
    deduplication: dict[str, float]
    remediation_acceptance: dict[str, float]
    notes: list[str]


# --------------------------------------------------------------------------- reports / notifications
class ReportCreate(BaseModel):
    assessment_id: str
    format: Literal["pdf", "csv", "json"] = "pdf"


class ReportOut(ORMModel):
    id: str
    assessment_id: str | None
    format: str
    state: str
    filename: str
    size_bytes: int
    checksum: str | None
    error: str | None
    created_at: datetime


class NotificationOut(BaseModel):
    id: str
    type: str
    severity: str
    title: str
    body: str
    link: str | None
    read_at: datetime | None
    created_at: datetime


class NotificationPreferencesIn(BaseModel):
    in_app: bool = True
    email: bool = True
    push: bool = True
    min_severity: Severity = Severity.MEDIUM
    event_types: list[str] = Field(default_factory=list)


class NotificationPreferencesOut(NotificationPreferencesIn):
    pass


class UnreadCountOut(BaseModel):
    unread: int


# --------------------------------------------------------------------------- billing / integrations
class PlanOut(ORMModel):
    code: str
    name: str
    price_inr_monthly: int
    scan_quota_monthly: int
    seat_limit: int
    features: list[str]


class SubscriptionOut(BaseModel):
    plan_code: str
    plan_name: str
    status: str
    provider: str
    current_period_end: datetime | None
    cancel_at_period_end: bool
    scans_used: int
    scan_quota: int
    seats_used: int
    seat_limit: int


class CheckoutIn(BaseModel):
    plan_code: str


class CheckoutOut(BaseModel):
    provider: str
    order_id: str | None
    amount_inr: int
    currency: str
    key_id: str | None
    message: str


class PaymentVerifyIn(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str


class InvoiceOut(ORMModel):
    id: str
    provider_invoice_id: str
    amount_inr: int
    status: str
    issued_at: datetime
    hosted_url: str | None


class IntegrationCreate(BaseModel):
    kind: Literal["slack", "jira", "github", "generic_webhook", "smtp"]
    name: str = Field(min_length=2, max_length=120)
    config: dict[str, Any]
    enabled: bool = True


class IntegrationOut(BaseModel):
    id: str
    kind: str
    name: str
    enabled: bool
    status: str
    last_tested_at: datetime | None
    config_preview: dict[str, str]


class WebhookCreate(BaseModel):
    url: str = Field(min_length=10, max_length=500, pattern=r"^https://")
    events: list[str] = Field(default_factory=lambda: ["finding.critical", "assessment.completed"])
    enabled: bool = True


class WebhookOut(BaseModel):
    id: str
    url: str
    events: list[str]
    enabled: bool
    failure_count: int
    last_status: str | None
    last_delivery_at: datetime | None
    secret: str | None = None


class WebhookTestOut(BaseModel):
    delivered: bool
    status_code: int | None
    error: str | None


# --------------------------------------------------------------------------- admin
class FeatureFlagIn(BaseModel):
    key: str = Field(min_length=3, max_length=64)
    description: str = ""
    enabled: bool = False


class FeatureFlagOut(ORMModel):
    key: str
    description: str
    enabled: bool
    updated_at: datetime


class AiConfigIn(BaseModel):
    provider: Literal["openai_compatible", "disabled"] = "disabled"
    base_url: str | None = Field(default=None, max_length=300)
    model: str | None = Field(default=None, max_length=100)
    api_key: str | None = Field(default=None, max_length=300)


class AiConfigOut(BaseModel):
    provider: str
    base_url: str | None
    model: str | None
    api_key_set: bool
    source: str


class AdminOverviewOut(BaseModel):
    users: int
    organizations: int
    assessments_by_state: dict[str, int]
    queue_depth: int
    workers_active: int
    scanner_health: list[dict[str, Any]]
    storage_bytes: int


# --------------------------------------------------------------------------- validation
class StrictEmail(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.lower()


# --------------------------------------------------------------------------- integrations
class IntegrationConfigureIn(BaseModel):
    values: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True


class IntegrationToggleIn(BaseModel):
    enabled: bool


class PackageIn(BaseModel):
    ecosystem: str = Field(min_length=1, max_length=40)
    name: str = Field(min_length=1, max_length=300)
    version: str | None = Field(default=None, max_length=100)


class DependencyLookupIn(BaseModel):
    packages: list[PackageIn] = Field(min_length=1, max_length=50)


class RepositoryScanIn(BaseModel):
    confirm: bool = False
    attestation: str | None = Field(default=None, max_length=2000)


class NotificationTestIn(BaseModel):
    to: EmailStr | None = None
    template: str = "scan_completed"
