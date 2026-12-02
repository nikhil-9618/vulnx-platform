"""Role-based access control. Permissions are enforced server-side, per organization."""
from __future__ import annotations

from app.core.constants import Role

# Fine grained permissions.
PERMISSIONS: dict[str, str] = {
    "org:read": "View organization",
    "org:update": "Update organization settings",
    "org:delete": "Delete organization",
    "members:read": "View members",
    "members:manage": "Invite/remove members and change roles",
    "projects:read": "View projects",
    "projects:write": "Create/update/archive projects",
    "projects:delete": "Delete projects",
    "assets:read": "View assets",
    "assets:write": "Register/update assets",
    "assets:delete": "Delete assets",
    "assets:verify": "Verify asset ownership",
    "authorizations:read": "View testing authorizations",
    "authorizations:manage": "Approve and revoke testing authorizations",
    "assessments:read": "View assessments",
    "assessments:create": "Create and schedule assessments",
    "assessments:control": "Cancel and retry assessments",
    "findings:read": "View findings and evidence",
    "findings:triage": "Change finding status, severity and assignment",
    "findings:comment": "Comment on findings",
    "remediation:read": "View remediation guidance",
    "remediation:propose": "Generate or propose remediation",
    "remediation:approve": "Approve remediation for a developer",
    "reports:read": "View reports",
    "reports:generate": "Generate reports",
    "notifications:read": "View notifications",
    "integrations:read": "View integrations",
    "integrations:manage": "Manage integrations and webhooks",
    "billing:read": "View subscription and invoices",
    "billing:manage": "Manage subscription and plan",
    "audit:read": "View audit trail",
    "analytics:read": "View analytics",
    "graph:read": "View security graph",
    "ai:use": "Use the AI security assistant",
}

_READ_ONLY = {
    "org:read",
    "members:read",
    "projects:read",
    "assets:read",
    "authorizations:read",
    "assessments:read",
    "findings:read",
    "remediation:read",
    "reports:read",
    "notifications:read",
    "analytics:read",
    "graph:read",
}

ROLE_PERMISSIONS: dict[Role, set[str]] = {
    Role.OWNER: set(PERMISSIONS),
    Role.SECURITY_ADMIN: {
        *_READ_ONLY,
        "org:update",
        "members:manage",
        "projects:write",
        "projects:delete",
        "assets:write",
        "assets:delete",
        "assets:verify",
        "authorizations:manage",
        "assessments:create",
        "assessments:control",
        "findings:triage",
        "findings:comment",
        "remediation:propose",
        "remediation:approve",
        "reports:generate",
        "integrations:read",
        "integrations:manage",
        "audit:read",
        "ai:use",
        "billing:read",
    },
    Role.ANALYST: {
        *_READ_ONLY,
        "projects:write",
        "assets:write",
        "assets:verify",
        "assessments:create",
        "assessments:control",
        "findings:triage",
        "findings:comment",
        "remediation:propose",
        "reports:generate",
        "integrations:read",
        "ai:use",
    },
    Role.DEVELOPER: {
        *_READ_ONLY,
        "findings:comment",
        "remediation:propose",
        "ai:use",
    },
    Role.AUDITOR: {
        *_READ_ONLY,
        "audit:read",
        "reports:generate",
    },
}

ROLE_LABELS = {
    Role.OWNER: "Organization Owner",
    Role.SECURITY_ADMIN: "Security Admin",
    Role.ANALYST: "Security Analyst",
    Role.DEVELOPER: "Developer",
    Role.AUDITOR: "Auditor",
}


def permissions_for(role: str) -> set[str]:
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return set()


def has_permission(role: str, permission: str) -> bool:
    return permission in permissions_for(role)


def assignable_roles(actor_role: str) -> list[str]:
    """Owners may grant any org role; security admins may not create another owner."""
    if actor_role == Role.OWNER:
        return [r.value for r in Role]
    if actor_role == Role.SECURITY_ADMIN:
        return [r.value for r in Role if r != Role.OWNER]
    return []


def can_manage_member(actor_role: str, target_role: str) -> bool:
    if actor_role == Role.OWNER:
        return True
    if actor_role == Role.SECURITY_ADMIN:
        return target_role != Role.OWNER
    return False
