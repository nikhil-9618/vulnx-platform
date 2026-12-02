"""Field-level encryption (AES-128-CBC + HMAC via Fernet) for integration secrets."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


def _fernet() -> Fernet:
    key = base64.urlsafe_b64encode(hashlib.sha256(settings.secret_key.encode()).digest())
    return Fernet(key)


def encrypt_str(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_str(value: str) -> str:
    return _fernet().decrypt(value.encode()).decode()


def encrypt_json(value: dict[str, Any]) -> str:
    return encrypt_str(json.dumps(value, separators=(",", ":"), sort_keys=True))


def decrypt_json(value: str) -> dict[str, Any]:
    try:
        return json.loads(decrypt_str(value))
    except (InvalidToken, ValueError):
        return {}


def redact_secret(value: str | None, keep: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - keep) + value[-2:]
