"""Authentication endpoints."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_db
from app.core.deps import client_ip, get_current_user, get_org_context, OrgContext
from app.core.errors import bad_request, unauthorized
from app.core.ratelimit import check_rate_limit
from app.core.rbac import permissions_for
from app.core.security import (
    TokenError,
    create_challenge_token,
    create_sse_ticket,
    decode_token,
    hash_token,
    verify_password,
)
from app.models import RefreshToken, User
from app.schemas import (
    ChangePasswordIn,
    EmailOnlyIn,
    LoginIn,
    LogoutIn,
    MeOut,
    MfaChallengeOut,
    MfaDisableIn,
    MfaEnableIn,
    MfaSetupOut,
    MfaVerifyIn,
    PasswordResetConfirmIn,
    ProfileUpdateIn,
    RefreshIn,
    RegisterIn,
    SessionOut,
    SseTicketOut,
    TokenOut,
    UserOut,
    VerifyEmailIn,
)
from app.services import auth as auth_service
from app.services.audit import record_audit
from app.services.email import send_email

router = APIRouter(prefix="/auth", tags=["auth"])


def _token_response(db: Session, user: User, request: Request, response: Response, refresh: str) -> TokenOut:
    return TokenOut(
        access_token=auth_service.create_access_token(user.id, platform_admin=user.is_platform_admin),
        expires_in=settings.access_token_ttl_seconds,
        refresh_token=refresh,
        user=UserOut.model_validate(user),
        memberships=auth_service.memberships(db, user),
    )


@router.post("/register", response_model=TokenOut, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    await check_rate_limit("register", client_ip(request), 10, 3600)
    user, _org, verification_token = auth_service.register_user(
        db,
        email=payload.email,
        password=payload.password,
        full_name=payload.full_name,
        organization_name=payload.organization_name,
        request=request,
    )
    access, refresh = auth_service.issue_tokens(db, user, request)
    db.commit()
    auth_service.set_refresh_cookie(response, refresh)
    result = _token_response(db, user, request, response, refresh)
    result.access_token = access
    if settings.environment != "production":
        result.verification_token = verification_token
    return result


@router.post("/login", response_model=TokenOut | MfaChallengeOut)
async def login(payload: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    await check_rate_limit("login-ip", client_ip(request), 30, 300)
    await check_rate_limit("login-email", payload.email.lower(), 10, 300)
    try:
        user = auth_service.authenticate(db, payload.email, payload.password)
    except Exception:
        auth_service.record_failed_login(db, payload.email, request)
        db.commit()
        raise
    if user.mfa_enabled:
        if not payload.mfa_code:
            db.commit()
            return MfaChallengeOut(challenge_token=create_challenge_token(user.id))
        if not auth_service.check_mfa_or_recovery(db, user, payload.mfa_code):
            auth_service.record_failed_login(db, payload.email, request)
            await check_rate_limit("mfa-fail", user.id, 5, 900)
            db.commit()
            raise unauthorized("Invalid authenticator code")
    access, refresh = auth_service.issue_tokens(db, user, request)
    record_audit(
        db, action="auth.login", entity_type="user", entity_id=user.id,
        organization_id=user.default_organization_id, actor=user, request=request,
    )
    db.commit()
    auth_service.set_refresh_cookie(response, refresh)
    result = _token_response(db, user, request, response, refresh)
    result.access_token = access
    return result


@router.post("/mfa/verify", response_model=TokenOut)
async def mfa_verify(payload: MfaVerifyIn, request: Request, response: Response, db: Session = Depends(get_db)):
    await check_rate_limit("mfa-verify", client_ip(request), 10, 300)
    try:
        claims = decode_token(payload.challenge_token, expected_type="mfa")
    except TokenError as exc:
        raise unauthorized("MFA challenge expired; sign in again") from exc
    user = db.get(User, claims["sub"])
    if user is None or not user.mfa_enabled:
        raise unauthorized("MFA is not enabled for this account")
    if not auth_service.check_mfa_or_recovery(db, user, payload.code):
        await check_rate_limit("mfa-fail", user.id, 5, 900)
        db.commit()
        raise unauthorized("Invalid authenticator code")
    access, refresh = auth_service.issue_tokens(db, user, request)
    record_audit(db, action="auth.login.mfa", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()
    auth_service.set_refresh_cookie(response, refresh)
    result = _token_response(db, user, request, response, refresh)
    result.access_token = access
    return result


@router.post("/refresh", response_model=TokenOut)
async def refresh(payload: RefreshIn | None = None, request: Request = None, response: Response = None, db: Session = Depends(get_db)):  # type: ignore[assignment]
    raw = (payload.refresh_token if payload else None) or request.cookies.get(settings.session_cookie_name)
    if not raw:
        raise unauthorized("No session to refresh")
    await check_rate_limit("refresh", client_ip(request), 60, 300)
    user, access, new_raw = auth_service.rotate_refresh(db, raw, request)
    db.commit()
    auth_service.set_refresh_cookie(response, new_raw)
    result = _token_response(db, user, request, response, new_raw)
    result.access_token = access
    return result


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    payload: LogoutIn | None = None,
    request: Request = None,  # type: ignore[assignment]
    response: Response = None,  # type: ignore[assignment]
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw = (payload.refresh_token if payload else None) or request.cookies.get(settings.session_cookie_name)
    auth_service.revoke_session(db, user, raw, all_sessions=bool(payload and payload.all_sessions))
    record_audit(db, action="auth.logout", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()
    auth_service.clear_refresh_cookie(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=MeOut)
def me(ctx: OrgContext = Depends(get_org_context)):
    return MeOut(
        user=UserOut.model_validate(ctx.user),
        memberships=auth_service.memberships(ctx.db, ctx.user),
        permissions=sorted(permissions_for(ctx.role)),
    )


@router.patch("/me", response_model=UserOut)
def update_profile(payload: ProfileUpdateIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.job_title is not None:
        user.job_title = payload.job_title
    record_audit(db, action="user.profile_updated", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()
    return UserOut.model_validate(user)


@router.post("/email/verify", response_model=UserOut)
def verify_email(payload: VerifyEmailIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    target = auth_service.consume_token(db, payload.token, "verify_email")
    if target.id != user.id:
        raise bad_request("This verification link belongs to a different account", code="invalid_token")
    target.is_email_verified = True
    record_audit(db, action="auth.email_verified", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()
    return UserOut.model_validate(target)


@router.post("/email/resend", status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(payload: EmailOnlyIn, request: Request, db: Session = Depends(get_db)):
    await check_rate_limit("resend-verify", payload.email.lower(), 3, 3600)
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if user and not user.is_email_verified:
        token = auth_service.issue_verification_token(db, user, "verify_email")
        send_email(
            user.email,
            "Verify your VulnX email",
            f"Confirm your email address: {settings.frontend_url}/verify-email?token={token}",
        )
        db.commit()
    return {"status": "accepted"}


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(payload: EmailOnlyIn, request: Request, db: Session = Depends(get_db)):
    await check_rate_limit("forgot", client_ip(request), 10, 3600)
    await check_rate_limit("forgot-email", payload.email.lower(), 3, 3600)
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if user and user.deleted_at is None:
        token = auth_service.issue_verification_token(db, user, "reset_password")
        send_email(
            user.email,
            "Reset your VulnX password",
            f"Reset your password (valid for one hour): {settings.frontend_url}/reset-password?token={token}\n\n"
            "If you did not request this, no action is required.",
        )
        record_audit(db, action="auth.password_reset_requested", entity_type="user", entity_id=user.id, actor=user, request=request)
        db.commit()
    return {"status": "accepted"}


@router.post("/password/reset", response_model=UserOut)
async def reset_password(payload: PasswordResetConfirmIn, request: Request, db: Session = Depends(get_db)):
    await check_rate_limit("reset", client_ip(request), 10, 3600)
    user = auth_service.reset_password(db, payload.token, payload.new_password)
    record_audit(db, action="auth.password_reset", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()
    return UserOut.model_validate(user)


@router.post("/password/change", status_code=status.HTTP_204_NO_CONTENT)
def change_password(payload: ChangePasswordIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    auth_service.change_password(db, user, payload.current_password, payload.new_password)
    record_audit(db, action="auth.password_changed", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()


@router.post("/mfa/setup", response_model=MfaSetupOut)
async def mfa_setup(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    await check_rate_limit("mfa-setup", user.id, 5, 3600)
    if user.mfa_enabled:
        raise bad_request("MFA is already enabled. Disable it before re-enrolling.", code="mfa_already_enabled")
    secret, codes = auth_service.setup_mfa(db, user)
    db.commit()
    return MfaSetupOut(secret=secret, otpauth_uri=auth_service.totp_uri(secret, user.email), recovery_codes=codes)


@router.post("/mfa/enable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_enable(payload: MfaEnableIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    auth_service.enable_mfa(db, user, payload.code)
    record_audit(db, action="auth.mfa_enabled", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()


@router.post("/mfa/disable", status_code=status.HTTP_204_NO_CONTENT)
def mfa_disable(payload: MfaDisableIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    auth_service.disable_mfa(db, user, payload.password, payload.code)
    record_audit(db, action="auth.mfa_disabled", entity_type="user", entity_id=user.id, actor=user, request=request)
    db.commit()


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    current_hash = hash_token(request.cookies.get(settings.session_cookie_name, ""))
    now = datetime.now(timezone.utc)
    rows = (
        db.execute(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user.id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .order_by(RefreshToken.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        SessionOut(
            id=t.id,
            user_agent=t.user_agent,
            ip_address=t.ip_address,
            created_at=t.created_at,
            expires_at=t.expires_at,
            current=t.token_hash == current_hash,
        )
        for t in rows
    ]


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_one_session(session_id: str, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    row = db.get(RefreshToken, session_id)
    if row is None or row.user_id != user.id:
        raise bad_request("Session not found", code="not_found")
    row.revoked_at = datetime.now(timezone.utc)
    record_audit(db, action="auth.session_revoked", entity_type="refresh_token", entity_id=row.id, actor=user, request=request)
    db.commit()


@router.post("/sse-ticket", response_model=SseTicketOut)
def sse_ticket(user: User = Depends(get_current_user)):
    return SseTicketOut(ticket=create_sse_ticket(user.id))
