"""Integration framework, GitHub connections, repositories, intel cache, email log.

Revision ID: 0003_integrations
Revises: 0002_row_level_security
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_integrations"
down_revision = "0002_row_level_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "integration_checks",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("credential_source", sa.String(length=16), nullable=False, server_default="none"),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_integration_checks_organization_id", "integration_checks", ["organization_id"])
    op.create_index("ix_integration_checks_provider", "integration_checks", ["provider"])
    op.create_index("ix_integration_checks_checked_at", "integration_checks", ["checked_at"])

    op.create_table(
        "github_connections",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("login", sa.String(length=120), nullable=False),
        sa.Column("avatar_url", sa.String(length=500), nullable=True),
        sa.Column("access_token_enc", sa.Text(), nullable=False),
        sa.Column("scopes", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("connected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("organization_id", "login", name="uq_github_org_login"),
    )
    op.create_index("ix_github_connections_organization_id", "github_connections", ["organization_id"])
    op.create_index("ix_github_connections_user_id", "github_connections", ["user_id"])

    op.create_table(
        "repositories",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("connection_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=24), nullable=False, server_default="github"),
        sa.Column("external_id", sa.String(length=64), nullable=False),
        sa.Column("full_name", sa.String(length=300), nullable=False),
        sa.Column("private", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("default_branch", sa.String(length=120), nullable=False, server_default="main"),
        sa.Column("html_url", sa.String(length=500), nullable=True),
        sa.Column("language", sa.String(length=60), nullable=True),
        sa.Column("asset_id", sa.String(length=36), nullable=True),
        sa.Column("authorized_by", sa.String(length=36), nullable=True),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["connection_id"], ["github_connections.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("organization_id", "provider", "external_id", name="uq_repo_org_external"),
    )
    op.create_index("ix_repositories_organization_id", "repositories", ["organization_id"])
    op.create_index("ix_repositories_connection_id", "repositories", ["connection_id"])
    op.create_index("ix_repositories_asset_id", "repositories", ["asset_id"])

    op.create_table(
        "intel_cache",
        sa.Column("key", sa.String(length=400), primary_key=True),
        sa.Column("source", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_intel_cache_expires_at", "intel_cache", ["expires_at"])

    op.create_table(
        "email_deliveries",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("organization_id", sa.String(length=36), nullable=True),
        sa.Column("to_email", sa.String(length=320), nullable=False),
        sa.Column("template", sa.String(length=60), nullable=False),
        sa.Column("subject", sa.String(length=200), nullable=False),
        sa.Column("provider", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("dedupe_key", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_email_deliveries_organization_id", "email_deliveries", ["organization_id"])
    op.create_index("ix_email_deliveries_to_email", "email_deliveries", ["to_email"])
    op.create_index("ix_email_deliveries_created_at", "email_deliveries", ["created_at"])


def downgrade() -> None:
    op.drop_table("email_deliveries")
    op.drop_table("intel_cache")
    op.drop_table("repositories")
    op.drop_table("github_connections")
    op.drop_table("integration_checks")
