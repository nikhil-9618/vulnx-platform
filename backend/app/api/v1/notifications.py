"""In-app notification feed and preferences."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, select

from app.core.db import utcnow
from app.core.deps import OrgContext, get_org_context, require
from app.core.errors import not_found
from app.models import Notification, NotificationPreference
from app.schemas import (
    NotificationTestIn,
    NotificationOut,
    NotificationPreferencesIn,
    NotificationPreferencesOut,
    Page,
    UnreadCountOut,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/notifications", tags=["notifications"])


@router.get("", response_model=Page[NotificationOut])
def list_notifications(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=25, ge=1, le=100),
    unread_only: bool = False,
    ctx: OrgContext = Depends(get_org_context),
):
    stmt = select(Notification).where(
        Notification.user_id == ctx.user.id, Notification.organization_id == ctx.org_id
    )
    if unread_only:
        stmt = stmt.where(Notification.read_at.is_(None))
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = ctx.db.execute(stmt.order_by(Notification.created_at.desc()).offset((page - 1) * size).limit(size)).scalars().all()
    return Page(
        items=[
            NotificationOut(
                id=n.id, type=n.type, severity=n.severity, title=n.title, body=n.body,
                link=n.link, read_at=n.read_at, created_at=n.created_at,
            )
            for n in rows
        ],
        total=int(total), page=page, size=size,
    )


@router.get("/unread-count", response_model=UnreadCountOut)
def unread_count(ctx: OrgContext = Depends(get_org_context)):
    count = ctx.db.execute(
        select(func.count(Notification.id)).where(
            Notification.user_id == ctx.user.id,
            Notification.organization_id == ctx.org_id,
            Notification.read_at.is_(None),
        )
    ).scalar_one()
    return UnreadCountOut(unread=int(count))


@router.post("/read-all", status_code=status.HTTP_204_NO_CONTENT)
def mark_all_read(ctx: OrgContext = Depends(get_org_context)):
    ctx.db.query(Notification).filter(
        Notification.user_id == ctx.user.id,
        Notification.organization_id == ctx.org_id,
        Notification.read_at.is_(None),
    ).update({"read_at": utcnow()}, synchronize_session=False)
    ctx.db.commit()


@router.post("/{notification_id}/read", response_model=NotificationOut)
def mark_read(notification_id: str, request: Request, ctx: OrgContext = Depends(get_org_context)):
    notification = ctx.db.get(Notification, notification_id)
    if notification is None or notification.user_id != ctx.user.id or notification.organization_id != ctx.org_id:
        raise not_found("Notification")
    if notification.read_at is None:
        notification.read_at = utcnow()
    record_audit(ctx.db, action="notification.read", entity_type="notification", entity_id=notification.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return NotificationOut(
        id=notification.id, type=notification.type, severity=notification.severity, title=notification.title,
        body=notification.body, link=notification.link, read_at=notification.read_at,
        created_at=notification.created_at,
    )


@router.get("/preferences", response_model=NotificationPreferencesOut)
def get_preferences(ctx: OrgContext = Depends(get_org_context)):
    pref = ctx.db.execute(
        select(NotificationPreference).where(
            NotificationPreference.user_id == ctx.user.id,
            NotificationPreference.organization_id == ctx.org_id,
        )
    ).scalar_one_or_none()
    if pref is None:
        return NotificationPreferencesOut()
    return NotificationPreferencesOut(
        in_app=pref.in_app, email=pref.email, push=pref.push, min_severity=pref.min_severity,
        event_types=pref.event_types,
    )


@router.put("/preferences", response_model=NotificationPreferencesOut)
def update_preferences(payload: NotificationPreferencesIn, request: Request, ctx: OrgContext = Depends(get_org_context)):
    pref = ctx.db.execute(
        select(NotificationPreference).where(
            NotificationPreference.user_id == ctx.user.id,
            NotificationPreference.organization_id == ctx.org_id,
        )
    ).scalar_one_or_none()
    if pref is None:
        pref = NotificationPreference(user_id=ctx.user.id, organization_id=ctx.org_id)
        ctx.db.add(pref)
    pref.in_app = payload.in_app
    pref.email = payload.email
    pref.push = payload.push
    pref.min_severity = payload.min_severity.value
    pref.event_types = payload.event_types
    record_audit(ctx.db, action="notification.preferences_updated", entity_type="notification_preference",
                 entity_id=pref.id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return NotificationPreferencesOut(
        in_app=pref.in_app, email=pref.email, push=pref.push, min_severity=pref.min_severity,
        event_types=pref.event_types,
    )


@router.post("/test")
def send_test_notification(
    request: Request,
    payload: NotificationTestIn | None = None,
    ctx: OrgContext = Depends(require("integrations:manage")),
):
    """Send one real test email to the caller (or a supplied address) and report the outcome."""
    from app.services import email as email_service
    from app.services import email_templates

    payload = payload or NotificationTestIn()
    recipient = payload.to or ctx.user.email
    template_name = payload.template if payload.template in email_templates.TEMPLATES else "notification"
    if template_name == "notification":
        rendered = email_templates.notification(
            ctx.user.full_name or "there",
            "Integration test",
            "This is a VulnX test notification. If you can read this, email delivery is configured.",
            None,
        )
    else:
        rendered = email_templates.scan_completed(
            ctx.user.full_name or "there", "Integration test assessment", "example asset", 0, ""
        )
    delivered = email_service.send_email(
        recipient,
        rendered.subject,
        rendered.text,
        html=rendered.html,
        template=template_name,
        organization_id=ctx.org_id,
        db=ctx.db,
    )
    record_audit(ctx.db, action="notification.tested", entity_type="notification", entity_id=ctx.user.id,
                 organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"template": template_name, "delivered": delivered})
    ctx.db.commit()
    return {
        "delivered": delivered,
        "template": template_name,
        "recipient": recipient,
        "deliveries": email_service.recent_deliveries(ctx.db, ctx.org_id, limit=5),
    }
