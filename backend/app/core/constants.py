"""Domain constants shared by API, workers and AI services."""
from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    OWNER = "owner"
    SECURITY_ADMIN = "security_admin"
    ANALYST = "analyst"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


class AssetType(StrEnum):
    WEBSITE = "website"
    DOMAIN = "domain"
    API = "api"
    REPOSITORY = "repository"
    ANDROID = "android"
    IOS = "ios"
    CONTAINER = "container"


class Environment(StrEnum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"


class AuthorizationStatus(StrEnum):
    DRAFT = "draft"
    PENDING = "pending"
    APPROVED = "approved"
    EXPIRED = "expired"
    REVOKED = "revoked"


class AssessmentState(StrEnum):
    PENDING = "pending"
    AUTHORIZATION_REQUIRED = "authorization_required"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_ASSESSMENT_STATES = frozenset({"completed", "failed", "cancelled"})


class ScanEngine(StrEnum):
    HTTP_PASSIVE = "http_passive"
    ZAP = "zap"
    OPENAPI = "openapi"
    SEMGREP = "semgrep"
    OSV = "osv"
    TRIVY = "trivy"
    MOBSF = "mobsf"
    GITLEAKS = "gitleaks"
    NMAP = "nmap"
    TESTSSL = "testssl"


class AssessmentProfile(StrEnum):
    PASSIVE = "passive"
    BASELINE = "baseline"
    AUTHORIZED_ACTIVE = "authorized_active"
    API_SECURITY = "api_security"
    MOBILE_STATIC = "mobile_static"
    SAST = "sast"
    SCA = "sca"
    CONTAINER = "container"


class FindingStatus(StrEnum):
    NEW = "new"
    UNDER_REVIEW = "under_review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    RETEST_REQUIRED = "retest_required"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SubscriptionStatus(StrEnum):
    ACTIVE = "active"
    TRIALING = "trialing"
    PAST_DUE = "past_due"
    CANCELED = "canceled"


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
SEVERITY_WEIGHT = {Severity.CRITICAL: 10.0, Severity.HIGH: 7.0, Severity.MEDIUM: 4.0, Severity.LOW: 1.5, Severity.INFO: 0.0}
CRITICALITY_WEIGHT = {Criticality.CRITICAL: 1.0, Criticality.HIGH: 0.8, Criticality.MEDIUM: 0.55, Criticality.LOW: 0.3}
ENV_EXPOSURE = {Environment.PRODUCTION: 1.0, Environment.STAGING: 0.6, Environment.DEVELOPMENT: 0.35}

OPEN_STATES = frozenset(
    {
        FindingStatus.NEW,
        FindingStatus.UNDER_REVIEW,
        FindingStatus.CONFIRMED,
        FindingStatus.ASSIGNED,
        FindingStatus.IN_PROGRESS,
        FindingStatus.RETEST_REQUIRED,
    }
)
RESOLVED_STATES = frozenset({FindingStatus.FIXED, FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK})
