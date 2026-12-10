"""Production configuration guardrails."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_production_rejects_sqlite_database():
    # SQLite on a container disk loses every row on each deploy or restart.
    with pytest.raises(ValidationError):
        Settings(
            environment="production",
            secret_key="test-only-secret-key",
            database_url="sqlite:////data/storage/vulnx.db",
        )


def test_production_accepts_postgres_and_normalises_driver():
    settings = Settings(
        environment="production",
        secret_key="test-only-secret-key",
        database_url="postgresql://vulnx:pw@db.example.com:5432/vulnx?sslmode=require",
    )
    assert settings.database_url.startswith("postgresql+psycopg://")
