"""PostgreSQL row-level security policies for tenant-owned tables.

Revision ID: 0002_row_level_security
Revises: 42aefdeeec8d
Create Date: 2026-11-30

The application always scopes queries by verified organization membership. These
policies add defence in depth for PostgreSQL deployments where the runtime role
is not the table owner:

    CREATE ROLE vulnx_app LOGIN PASSWORD '...';
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vulnx_app;
    -- Run migrations as the owner, the API as vulnx_app.

The API sets ``app.organization_id`` transaction-locally on every org-scoped
request (see app/core/deps.py). Platform administrators set
``app.is_platform_admin`` and are allowed through for operational views.

SQLite (development/test) does not implement RLS; this revision is a no-op there.
"""
from __future__ import annotations

from alembic import op

revision = "0002_row_level_security"
down_revision = "42aefdeeec8d"
branch_labels = None
depends_on = None

# Tables that carry organization_id directly.
TENANT_TABLES = [
    "ai_analysis",
    "audit_logs",
    "integrations",
    "invoices",
    "notification_preferences",
    "payment_events",
    "usage_records",
    "webhooks",
    "notifications",
    "reports",
    "subscriptions",
    "invitations",
    "organization_members",
    "projects",
    "assets",
    "assessment_schedules",
    "assessments",
    "asset_relationships",
    "authorizations",
    "findings",
    "scan_jobs",
]

# Child tables inherit tenant ownership through their parent row.
CHILD_POLICIES = {
    "finding_events": "EXISTS (SELECT 1 FROM findings f WHERE f.id = finding_events.finding_id)",
    "comments": "EXISTS (SELECT 1 FROM findings f WHERE f.id = comments.finding_id)",
    "evidence": "EXISTS (SELECT 1 FROM findings f WHERE f.id = evidence.finding_id)",
    "remediations": "EXISTS (SELECT 1 FROM findings f WHERE f.id = remediations.finding_id)",
    "finding_fingerprints": "EXISTS (SELECT 1 FROM findings f WHERE f.id = finding_fingerprints.finding_id)",
    "risk_assessments": "EXISTS (SELECT 1 FROM findings f WHERE f.id = risk_assessments.finding_id)",
    "remediation_history": (
        "EXISTS (SELECT 1 FROM remediations r JOIN findings f ON f.id = r.finding_id "
        "WHERE r.id = remediation_history.remediation_id)"
    ),
    "asset_components": "EXISTS (SELECT 1 FROM assets a WHERE a.id = asset_components.asset_id)",
    "project_members": "EXISTS (SELECT 1 FROM projects p WHERE p.id = project_members.project_id)",
    "authorization_scopes": (
        "EXISTS (SELECT 1 FROM authorizations a WHERE a.id = authorization_scopes.authorization_id)"
    ),
}

TENANT_EXPRESSION = (
    "organization_id = current_setting('app.organization_id', true) "
    "OR current_setting('app.is_platform_admin', true) = 'true'"
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in TENANT_TABLES:
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            f"USING ({TENANT_EXPRESSION}) WITH CHECK ({TENANT_EXPRESSION})"
        )
    for table, parent in CHILD_POLICIES.items():
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" USING ({parent}'
            f" OR current_setting('app.is_platform_admin', true) = 'true')"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in [*TENANT_TABLES, *CHILD_POLICIES]:
        op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')
        op.execute(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY')
