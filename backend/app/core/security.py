"""Cryptographic primitives: Argon2id passwords, rotating JWT sessions, TOTP MFA."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.core.config import settings

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
DUMMY_HASH = _hasher.hash("vulnx-dummy-password-for-timing-parity")


class TokenError(Exception):
    pass


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    """Constant-ish work even for unknown users, to avoid user enumeration by timing."""
    try:
        return _hasher.verify(hashed or DUMMY_HASH, password) and bool(hashed)
    except (VerifyMismatchError, InvalidHashError):
        return False


def password_is_strong(password: str) -> tuple[bool, str]:
    if len(password) < 12:
        return False, "Password must be at least 12 characters long."
    classes = sum(
        1
        for test in (
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        )
        if test
    )
    if classes < 3:
        return False, "Use at least three character classes (lowercase, uppercase, digit, symbol)."
    if password.lower() in {"password1234", "vulnxvulnx12", "letmein12345"}:
        return False, "This password is too common."
    return True, ""


def _encode(payload: dict[str, Any]) -> str:
    return jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)


def create_access_token(user_id: str, *, platform_admin: bool = False) -> str:
    now = datetime.now(timezone.utc)
    return _encode(
        {
            "sub": user_id,
            "typ": "access",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=settings.access_token_ttl_seconds)).timestamp()),
            "jti": str(uuid.uuid4()),
            "adm": platform_admin,
        }
    )


def create_challenge_token(user_id: str) -> str:
    now = datetime.now(timezone.utc)
    return _encode(
        {
            "sub": user_id,
            "typ": "mfa",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=300)).timestamp()),
            "jti": str(uuid.uuid4()),
        }
    )


def create_sse_ticket(user_id: str) -> str:
    now = datetime.now(timezone.utc)
    return _encode(
        {
            "sub": user_id,
            "typ": "sse",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=60)).timestamp()),
            "jti": str(uuid.uuid4()),
        }
    )


def decode_token(token: str, *, expected_type: str = "access") -> dict[str, Any]:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:  # expired, wrong signature, malformed
        raise TokenError("Invalid or expired token") from exc
    if payload.get("typ") != expected_type:
        raise TokenError("Unexpected token type")
    if not payload.get("sub"):
        raise TokenError("Token missing subject")
    return payload


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(count)]
    return codes, [hash_token(code) for code in codes]


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=settings.mfa_issuer)


def verify_totp(secret: str, code: str) -> bool:
    if not code or not secret:
        return False
    return pyotp.TOTP(secret).verify(code.strip().replace(" ", ""), valid_window=1)


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())
