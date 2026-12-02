"""Subscriptions, checkout and payment-provider webhooks.

Paid plans are activated only by a signature-verified provider webhook, never by
a browser-side "payment succeeded" callback. Card data never reaches VulnX.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select

from app.core.config import settings
from app.core.db import utcnow
from app.core.deps import OrgContext, get_current_user, require
from app.core.errors import ApiError, bad_request, not_found
from app.models import (
    Invoice,
    Organization,
    OrganizationMember,
    PaymentEvent,
    Plan,
    Subscription,
    User,
)
from app.schemas import (
    CheckoutIn,
    CheckoutOut,
    InvoiceOut,
    PaymentVerifyIn,
    PlanOut,
    SubscriptionOut,
)
from app.services.audit import record_audit
from app.services.notifications import notify_admins
from app.services.quotas import usage_this_month

router = APIRouter(prefix="/billing", tags=["billing"])

RAZORPAY_API = "https://api.razorpay.com/v1"


@router.get("/plans", response_model=list[PlanOut])
def list_plans(user: User = Depends(get_current_user)):
    from app.core.db import SessionLocal

    with SessionLocal() as db:
        rows = db.execute(select(Plan).order_by(Plan.sort_order)).scalars().all()
        return [PlanOut.model_validate(row) for row in rows]


def _subscription_out(db, ctx: OrgContext) -> SubscriptionOut:
    subscription = db.execute(select(Subscription).where(Subscription.organization_id == ctx.org_id)).scalar_one_or_none()
    plan_code = subscription.plan_code if subscription else ctx.organization.plan_code
    plan = db.get(Plan, plan_code)
    seats = db.execute(
        select(func.count(OrganizationMember.id)).where(OrganizationMember.organization_id == ctx.org_id)
    ).scalar_one()
    return SubscriptionOut(
        plan_code=plan_code,
        plan_name=plan.name if plan else plan_code,
        status=subscription.status if subscription else "active",
        provider=subscription.provider if subscription else "internal",
        current_period_end=subscription.current_period_end if subscription else None,
        cancel_at_period_end=subscription.cancel_at_period_end if subscription else False,
        scans_used=usage_this_month(db, ctx.org_id),
        scan_quota=plan.scan_quota_monthly if plan else 0,
        seats_used=int(seats),
        seat_limit=plan.seat_limit if plan else 0,
    )


@router.get("/subscription", response_model=SubscriptionOut)
def get_subscription(ctx: OrgContext = Depends(require("billing:read"))):
    return _subscription_out(ctx.db, ctx)


@router.post("/checkout", response_model=CheckoutOut)
async def checkout(payload: CheckoutIn, ctx: OrgContext = Depends(require("billing:manage"))):
    plan = ctx.db.get(Plan, payload.plan_code)
    if plan is None:
        raise not_found("Plan")
    if plan.price_inr_monthly <= 0:
        raise bad_request("The free plan does not require checkout", code="free_plan")
    if settings.payment_provider == "disabled" or not settings.razorpay_key_id or not settings.razorpay_key_secret:
        raise ApiError(
            503,
            "billing_not_configured",
            "Online checkout is not configured on this deployment. Contact sales or configure the Razorpay keys.",
            details={"provider": settings.payment_provider, "plan": plan.code},
        )
    order_payload = {
        "amount": plan.price_inr_monthly * 100,
        "currency": "INR",
        "receipt": f"vulnx-{ctx.org_id[:12]}-{plan.code}"[:40],
        "notes": {"organization_id": ctx.org_id, "plan_code": plan.code, "email": ctx.user.email},
    }
    try:
        with httpx.Client(timeout=15, auth=(settings.razorpay_key_id, settings.razorpay_key_secret)) as client:
            response = client.post(f"{RAZORPAY_API}/orders", json=order_payload)
            response.raise_for_status()
            order = response.json()
    except httpx.HTTPError as exc:
        raise ApiError(502, "payment_provider_error", "The payment provider rejected the order request.") from exc
    record_audit(ctx.db, action="billing.checkout_created", entity_type="subscription", entity_id=order.get("id"),
                 organization_id=ctx.org_id, actor=ctx.user, metadata={"plan": plan.code, "order_id": order.get("id")})
    ctx.db.commit()
    return CheckoutOut(
        provider="razorpay",
        order_id=order.get("id"),
        amount_inr=plan.price_inr_monthly,
        currency="INR",
        key_id=settings.razorpay_key_id,
        message="Complete the payment in the provider checkout. The plan activates only after the verified webhook is processed.",
    )


@router.post("/payments/verify")
def verify_payment(payload: PaymentVerifyIn, request: Request, ctx: OrgContext = Depends(require("billing:manage"))):
    if not settings.razorpay_key_secret:
        raise ApiError(503, "billing_not_configured", "Payment verification is not configured.")
    expected = hmac.new(
        settings.razorpay_key_secret.encode(),
        f"{payload.razorpay_order_id}|{payload.razorpay_payment_id}".encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, payload.razorpay_signature):
        raise bad_request("Payment signature verification failed", code="invalid_signature")
    record_audit(ctx.db, action="billing.payment_signature_verified", entity_type="payment",
                 entity_id=payload.razorpay_payment_id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return {
        "verified": True,
        "status": "awaiting_provider_confirmation",
        "message": "Signature verified. Your plan activates when the signed provider webhook is processed.",
    }


def _verify_webhook(raw: bytes, signature: str) -> bool:
    if not settings.razorpay_webhook_secret or not signature:
        return False
    expected = hmac.new(settings.razorpay_webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def _activate(db, *, organization_id: str, plan_code: str, provider_ref: str | None, payment_amount: int | None) -> str:
    org = db.get(Organization, organization_id)
    plan = db.get(Plan, plan_code)
    if org is None or plan is None:
        return "unknown_organization_or_plan"
    if payment_amount is not None and payment_amount < plan.price_inr_monthly * 100:
        return "amount_below_plan_price"
    subscription = db.execute(select(Subscription).where(Subscription.organization_id == org.id)).scalar_one_or_none()
    now = utcnow()
    if subscription is None:
        subscription = Subscription(organization_id=org.id, plan_code=plan.code)
        db.add(subscription)
    subscription.plan_code = plan.code
    subscription.status = "active"
    subscription.provider = "razorpay"
    subscription.provider_subscription_id = provider_ref
    subscription.current_period_start = now
    subscription.current_period_end = now + timedelta(days=30)
    subscription.cancel_at_period_end = False
    org.plan_code = plan.code
    notify_admins(
        db, org.id, event="billing.subscription_changed",
        title=f"Subscription active: {plan.name}",
        body=f"Your organization is now on the {plan.name} plan (₹{plan.price_inr_monthly}/month).",
        link="/billing", severity="info",
    )
    return "activated"


@router.post("/webhook")
async def payment_webhook(request: Request):
    raw = await request.body()
    signature = request.headers.get("x-razorpay-signature", "")
    if not settings.razorpay_webhook_secret:
        raise ApiError(503, "billing_not_configured", "Webhook secret is not configured.")
    if not _verify_webhook(raw, signature):
        raise ApiError(400, "invalid_signature", "Webhook signature verification failed.")
    try:
        event = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise bad_request("Webhook body is not valid JSON") from exc
    event_id = request.headers.get("x-razorpay-event-id") or hashlib.sha256(raw).hexdigest()[:40]
    digest = hashlib.sha256(raw).hexdigest()
    event_type = str(event.get("event", "unknown"))

    from app.core.db import SessionLocal

    with SessionLocal() as db:
        if db.execute(select(PaymentEvent).where(PaymentEvent.provider_event_id == event_id)).first():
            return {"status": "duplicate", "event": event_type}
        payload = event.get("payload") or {}
        entity = {}
        for key in ("payment", "subscription", "invoice"):
            block = payload.get(key) or {}
            if isinstance(block, dict) and isinstance(block.get("entity"), dict):
                entity = block["entity"]
                break
        notes = entity.get("notes") or {}
        organization_id = notes.get("organization_id")
        plan_code = notes.get("plan_code")
        provider_ref = entity.get("order_id") or entity.get("subscription_id") or entity.get("id")
        amount = entity.get("amount") if isinstance(entity.get("amount"), int) else None

        payment_event = PaymentEvent(
            provider="razorpay", provider_event_id=event_id, event_type=event_type,
            organization_id=organization_id, payload_digest=digest, verified=True,
        )
        db.add(payment_event)
        result = "ignored"
        if event_type in {"payment.captured", "subscription.activated", "subscription.charged", "order.paid"}:
            if organization_id and plan_code:
                result = _activate(
                    db, organization_id=organization_id, plan_code=plan_code,
                    provider_ref=provider_ref, payment_amount=amount,
                )
            else:
                result = "missing_organization_metadata"
        elif event_type == "subscription.cancelled":
            subscription = db.execute(
                select(Subscription).where(Subscription.organization_id == organization_id)
            ).scalar_one_or_none() if organization_id else None
            if subscription:
                subscription.cancel_at_period_end = True
                subscription.status = "canceled"
                result = "cancellation_recorded"
        elif event_type in {"invoice.paid", "invoice.payment_succeeded"} and organization_id:
            invoice_id = str(entity.get("id") or digest[:16])
            existing = db.execute(select(Invoice).where(Invoice.provider_invoice_id == invoice_id)).scalar_one_or_none()
            if existing is None:
                db.add(
                    Invoice(
                        organization_id=organization_id,
                        provider_invoice_id=invoice_id,
                        amount_inr=int((amount or 0) / 100),
                        status=str(entity.get("status") or "paid"),
                        issued_at=utcnow(),
                        hosted_url=(entity.get("short_url") or None),
                    )
                )
            result = "invoice_recorded"
        payment_event.processed_at = utcnow()
        db.commit()
        if result.startswith("amount_below") or result.startswith("missing"):
            raise ApiError(400, result, "Webhook payload could not be applied to a subscription.", details={"event": event_type})
        return {"status": result, "event": event_type}


@router.get("/invoices", response_model=list[InvoiceOut])
def invoices(ctx: OrgContext = Depends(require("billing:read"))):
    rows = ctx.db.execute(
        select(Invoice).where(Invoice.organization_id == ctx.org_id).order_by(Invoice.issued_at.desc()).limit(100)
    ).scalars().all()
    return [InvoiceOut.model_validate(row) for row in rows]


@router.post("/cancel", response_model=SubscriptionOut)
async def cancel_subscription(request: Request, ctx: OrgContext = Depends(require("billing:manage"))):
    subscription = ctx.db.execute(select(Subscription).where(Subscription.organization_id == ctx.org_id)).scalar_one_or_none()
    if subscription is None or subscription.provider == "internal" or subscription.plan_code == "free":
        raise bad_request("There is no paid subscription to cancel", code="no_paid_subscription")
    if settings.payment_provider != "disabled" and subscription.provider_subscription_id and settings.razorpay_key_id:
        try:
            with httpx.Client(timeout=15, auth=(settings.razorpay_key_id, settings.razorpay_key_secret)) as client:
                client.post(f"{RAZORPAY_API}/subscriptions/{subscription.provider_subscription_id}/cancel", json={"cancel_at_cycle_end": 1})
        except httpx.HTTPError:
            pass
    subscription.cancel_at_period_end = True
    record_audit(ctx.db, action="billing.subscription_cancel_requested", entity_type="subscription",
                 entity_id=subscription.id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
    return _subscription_out(ctx.db, ctx)
