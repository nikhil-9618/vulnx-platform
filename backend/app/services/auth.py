"""Authentication flows: registration, login, rotating refresh sessions, MFA."""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import Role
from app.core.crypto import encrypt_json, decrypt_json
from app.core.errors import ApiError, bad_request, conflict, unauthorized
from app.core.security import (
    constant_time_equals,
    create_access_token,
    generate_recovery_codes,
    hash_password,
    hash_token,
    new_refresh_token,
    new_totp_secret,
    password_is_strong,
    totp_uri,
    verify_password,
    verify_totp,
)
from app.models import (
    OneTimeToken,
    Organization,
    OrganizationMember,
    Plan,
    RefreshToken,
    Subscription,
    UsageRecord,
    User,
)
from app.services.audit import record_audit
from app.services.email import send_email


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:48] or "workspace"
    return slug


def unique_slug(db: Session, base: str) -> str:
    slug = slugify(base)
    candidate = slug
    index = 1
    while db.execute(select(Organization.id).where(Organization.slug == candidate)).first():
        index += 1
        candidate = f"{slug}-{index}"
    return candidate


def memberships(db: Session, user: User) -> list[dict]:
    rows = db.execute(
        select(OrganizationMember, Organization)
        .join(Organization, Organization.id == OrganizationMember.organization_id)
        .where(OrganizationMember.user_id == user.id, Organization.deleted_at.is_(None))
        .order_by(OrganizationMember.created_at)
    ).all()
    return [
        {
            "organization_id": org.id,
            "organization_name": org.name,
            "organization_slug": org.slug,
            "role": member.role,
            "plan_code": org.plan_code,
        }
        for member, org in rows
    ]


def ensure_plan(db: Session, code: str) -> Plan | None:
    return db.get(Plan, code)


def create_organization(db: Session, user: User, name: str, *, role: str = Role.OWNER) -> Organization:
    org = Organization(name=name.strip(), slug=unique_slug(db, name), created_by=user.id, plan_code="free")
    db.add(org)
    db.flush()
    db.add(OrganizationMember(organization_id=org.id, user_id=user.id, role=role))
    if db.get(Plan, "free") is not None:
        db.add(Subscription(organization_id=org.id, plan_code="free", status="active", provider="internal"))
    if not user.default_organization_id:
        user.default_organization_id = org.id
    period = utcnow().strftime("%Y-%m")
    db.add(UsageRecord(organization_id=org.id, kind="assessment", quantity=0, period=period))
    return org


def issue_verification_token(db: Session, user: User, purpose: str, ttl_seconds: int | None = None) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(
        OneTimeToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(seconds=ttl_seconds or settings.email_token_ttl_seconds),
        )
    )
    return raw


def consume_token(db: Session, raw: str, purpose: str) -> User:
    row = db.execute(
        select(OneTimeToken).where(
            OneTimeToken.token_hash == hash_token(raw),
            OneTimeToken.purpose == purpose,
            OneTimeToken.consumed_at.is_(None),
        )
    ).scalar_one_or_none()
    if row is None or (_as_aware(row.expires_at) or utcnow()) < utcnow():
        raise bad_request("This link is invalid or has expired.", code="invalid_token")
    row.consumed_at = utcnow()
    user = db.get(User, row.user_id)
    if user is None:
        raise bad_request("This link is invalid or has expired.", code="invalid_token")
    return user


def register_user(
    db: Session,
    *,
    email: str,
    password: str,
    full_name: str,
    organization_name: str | None,
    request: Request | None = None,
) -> tuple[User, Organization, str]:
    email = email.strip().lower()
    if db.execute(select(User.id).where(User.email == email)).first():
        raise conflict("An account with this email already exists.", code="email_taken")
    strong, message = password_is_strong(password)
    if not strong:
        raise ApiError(422, "weak_password", message)
    user = User(
        email=email,
        full_name=full_name.strip(),
        password_hash=hash_password(password),
    )
    db.add(user)
    db.flush()
    org = create_organization(db, user, organization_name or f"{full_name.split()[0]}'s workspace")
    token = issue_verification_token(db, user, "verify_email")
    db.flush()
    record_audit(
        db, action="auth.registered", entity_type="user", entity_id=user.id,
        organization_id=org.id, actor=user, request=request,
    )
    send_email(
        user.email,
        "Verify your VulnX email",
        f"Welcome to VulnX.\n\nConfirm your email address:\n{settings.frontend_url}/verify-email?token={token}\n\n"
        "This link expires in one hour. If you did not create this account, ignore this message.",
    )
    return user, org, token


def record_failed_login(db: Session, email: str, request: Request | None) -> None:
    record_audit(
        db, action="auth.login_failed", entity_type="user", actor_email=None, request=request,
        metadata={"email": email},
    )


def authenticate(db: Session, email: str, password: str) -> User:
    user = db.execute(select(User).where(User.email == email.strip().lower())).scalar_one_or_none()
    if user is None or user.deleted_at is not None or not user.is_active:
        verify_password(password, None)
        raise unauthorized("Invalid email or password")
    locked = _as_aware(user.locked_until)
    if locked and locked > utcnow():
        raise ApiError(423, "account_locked", "Too many failed attempts. Try again later.")
    if not verify_password(password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= 5:
            user.locked_until = utcnow() + timedelta(minutes=15)
            user.failed_login_count = 0
        db.flush()
        raise unauthorized("Invalid email or password")
    user.failed_login_count = 0
    user.locked_until = None
    return user


def issue_tokens(db: Session, user: User, request: Request | None) -> tuple[str, str]:
    raw = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=str(uuid.uuid4()),
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(seconds=settings.refresh_token_ttl_seconds),
            user_agent=(request.headers.get("user-agent", "")[:300] if request else None),
            ip_address=(request.client.host if request and request.client else None),
        )
    )
    user.last_login_at = utcnow()
    return create_access_token(user.id, platform_admin=user.is_platform_admin), raw


def rotate_refresh(db: Session, raw: str, request: Request | None) -> tuple[User, str, str]:
    row = db.execute(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw))).scalar_one_or_none()
    if row is None:
        raise unauthorized("Session is no longer valid")
    if row.revoked_at is not None:
        # Reuse of a rotated token: assume theft and revoke the whole family.
        db.query(RefreshToken).filter(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None)).update(
            {"revoked_at": utcnow()}
        )
        db.commit()
        raise unauthorized("Session reuse detected; all sessions in this family were revoked")
    if (_as_aware(row.expires_at) or utcnow()) <= utcnow():
        raise unauthorized("Session expired")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active or user.deleted_at is not None:
        raise unauthorized("Account is not active")
    row.revoked_at = utcnow()
    new_raw = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=row.family_id,
            token_hash=hash_token(new_raw),
            expires_at=utcnow() + timedelta(seconds=settings.refresh_token_ttl_seconds),
            user_agent=(request.headers.get("user-agent", "")[:300] if request else None),
            ip_address=(request.client.host if request and request.client else None),
        )
    )
    return user, create_access_token(user.id, platform_admin=user.is_platform_admin), new_raw


def revoke_session(db: Session, user: User, raw: str | None, *, all_sessions: bool = False) -> None:
    query = db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
    if not all_sessions:
        if not raw:
            raise bad_request("refresh_token or all_sessions is required")
        query = query.filter(RefreshToken.token_hash == hash_token(raw))
    query.update({"revoked_at": utcnow()}, synchronize_session=False)


def set_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        settings.session_cookie_name,
        token,
        max_age=settings.refresh_token_ttl_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path=f"{settings.api_prefix}/auth",
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(settings.session_cookie_name, path=f"{settings.api_prefix}/auth")


def setup_mfa(db: Session, user: User) -> tuple[str, list[str]]:
    secret = new_totp_secret()
    codes, hashed_codes = generate_recovery_codes()
    user.mfa_secret_enc = encrypt_json({"secret": secret})
    user.recovery_codes_enc = encrypt_json({"codes": hashed_codes})
    user.mfa_enabled = False
    db.flush()
    return secret, codes


def mfa_secret(user: User) -> str | None:
    if not user.mfa_secret_enc:
        return None
    return decrypt_json(user.mfa_secret_enc).get("secret")


def enable_mfa(db: Session, user: User, code: str) -> None:
    secret = mfa_secret(user)
    if not secret or not verify_totp(secret, code):
        raise bad_request("Invalid authenticator code", code="invalid_mfa_code")
    user.mfa_enabled = True
    db.flush()


def check_mfa_or_recovery(db: Session, user: User, code: str) -> bool:
    secret = mfa_secret(user)
    if secret and verify_totp(secret, code):
        return True
    if not user.recovery_codes_enc:
        return False
    stored = decrypt_json(user.recovery_codes_enc).get("codes", [])
    hashed = hash_token(code.strip())
    if any(constant_time_equals(hashed, entry) for entry in stored):
        user.recovery_codes_enc = encrypt_json({"codes": [c for c in stored if c != hashed]})
        db.flush()
        return True
    return False


def disable_mfa(db: Session, user: User, password: str, code: str | None) -> None:
    if not verify_password(password, user.password_hash):
        raise unauthorized("Password is incorrect")
    if user.mfa_enabled and not (code and check_mfa_or_recovery(db, user, code)):
        raise bad_request("Authenticator code required to disable MFA", code="invalid_mfa_code")
    user.mfa_enabled = False
    user.mfa_secret_enc = None
    user.recovery_codes_enc = None
    db.flush()


def change_password(db: Session, user: User, current: str, new: str) -> None:
    if not verify_password(current, user.password_hash):
        raise unauthorized("Current password is incorrect")
    strong, message = password_is_strong(new)
    if not strong:
        raise ApiError(422, "weak_password", message)
    user.password_hash = hash_password(new)
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None)).update(
        {"revoked_at": utcnow()}
    )
    db.flush()


def reset_password(db: Session, raw_token: str, new_password: str) -> User:
    user = consume_token(db, raw_token, "reset_password")
    strong, message = password_is_strong(new_password)
    if not strong:
        raise ApiError(422, "weak_password", message)
    user.password_hash = hash_password(new_password)
    user.failed_login_count = 0
    user.locked_until = None
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None)).update(
        {"revoked_at": utcnow()}
    )
    db.flush()
    return user
