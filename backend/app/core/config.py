"""Central configuration. Every value can be overridden with VULNX_-prefixed env vars."""
from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VULNX_", env_file=(REPO_ROOT / ".env", BACKEND_DIR / ".env"), extra="ignore"
    )

    environment: Literal["development", "test", "production"] = "development"
    app_name: str = "VulnX"
    version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    auto_create_tables: bool = True
    public_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:3000"

    # --- persistence -----------------------------------------------------
    database_url: str = f"sqlite:///{REPO_ROOT / 'vulnx.db'}"
    redis_url: str = "redis://localhost:6379/0"
    queue_mode: Literal["inline", "celery"] = "inline"

    # --- auth ------------------------------------------------------------
    secret_key: str = ""
    jwt_algorithm: str = "HS256"
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 604800
    email_token_ttl_seconds: int = 3600
    mfa_issuer: str = "VulnX"
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""

    # --- transport / web -------------------------------------------------
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:3000", "http://localhost:5173"]
    session_cookie_name: str = "vulnx_session"
    cookie_secure: bool = False
    trusted_hosts: Annotated[list[str], NoDecode] = [
        "localhost", "127.0.0.1", "testserver", "*.agent37.app", "*.style.dev", "*.freebuff.site", "*.freebuff.com"
    ]

    # --- scan safety -----------------------------------------------------
    storage_dir: str = str(REPO_ROOT / "var" / "storage")
    scan_timeout_seconds: int = 900
    scan_max_concurrency: int = 2
    scanner_max_memory_mb: int = 768
    scanner_allowed_ports: Annotated[list[int], NoDecode] = [80, 443]
    # Development-only escape hatch for the bundled intentional test target.
    allow_private_targets: bool = False
    user_agent: str = "VulnX-Scanner/1.0 (+https://vulnx.example/security)"

    # --- scanner backends -------------------------------------------------
    zap_api_url: str = ""
    zap_api_key: str = ""
    semgrep_bin: str = "semgrep"
    osv_scanner_bin: str = "osv-scanner"
    trivy_bin: str = "trivy"
    mobsf_url: str = ""
    mobsf_api_key: str = ""

    # --- AI ---------------------------------------------------------------
    ai_provider: Literal["openai_compatible", "disabled"] = "disabled"
    ai_base_url: str = "https://api.openai.com/v1"
    ai_api_key: str = ""
    ai_model: str = "gpt-4o-mini"
    ai_timeout_seconds: int = 30
    ai_max_context_chars: int = 12000

    # --- email ------------------------------------------------------------
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "security@vulnx.example"

    # --- payments ---------------------------------------------------------
    payment_provider: Literal["razorpay", "disabled"] = "disabled"
    razorpay_key_id: str = ""
    razorpay_key_secret: str = ""
    razorpay_webhook_secret: str = ""

    # --- observability ----------------------------------------------------
    otel_exporter_otlp_endpoint: str = ""
    metrics_enabled: bool = True

    @field_validator("cors_origins", "trusted_hosts", "scanner_allowed_ports", mode="before")
    @classmethod
    def _split_csv(cls, value):  # noqa: ANN001
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    @model_validator(mode="after")
    def _production_guardrails(self) -> "Settings":
        if self.secret_key:
            return self
        if self.environment == "production":
            raise ValueError("VULNX_SECRET_KEY must be set in production")
        self.secret_key = secrets.token_urlsafe(48)
        return self

    @property
    def storage_path(self) -> Path:
        return Path(self.storage_dir)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
os.makedirs(settings.storage_path, exist_ok=True)
