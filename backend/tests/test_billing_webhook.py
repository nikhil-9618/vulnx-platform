"""Billing activation must come from a verified provider webhook."""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid

from app.core.config import settings


def _signature(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_webhook_rejects_invalid_signature(client, register, monkeypatch):
    owner = register()
    monkeypatch.setattr(settings, "razorpay_webhook_secret", "whsec_test_secret")
    body = json.dumps({"event": "payment.captured", "payload": {}}).encode()
    response = client.post(
        "/api/v1/billing/webhook",
        content=body,
        headers={"content-type": "application/json", "x-razorpay-signature": "deadbeef"},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_signature"


def test_verified_webhook_activates_subscription_once(client, register, monkeypatch):
    owner = register()
    monkeypatch.setattr(settings, "razorpay_webhook_secret", "whsec_test_secret")
    event_id = f"evt_{uuid.uuid4()}"
    body = json.dumps(
        {
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_test_123",
                        "order_id": "order_test_123",
                        "amount": 599900,
                        "notes": {"organization_id": owner["org_id"], "plan_code": "startup"},
                    }
                }
            },
        }
    ).encode()
    headers = {
        "content-type": "application/json",
        "x-razorpay-signature": _signature("whsec_test_secret", body),
        "x-razorpay-event-id": event_id,
    }
    activated = client.post("/api/v1/billing/webhook", content=body, headers=headers)
    assert activated.status_code == 200, activated.text
    assert activated.json()["status"] == "activated"

    subscription = client.get("/api/v1/billing/subscription", headers=owner["headers"])
    assert subscription.status_code == 200
    assert subscription.json()["plan_code"] == "startup"
    assert subscription.json()["scan_quota"] == 300

    duplicate = client.post("/api/v1/billing/webhook", content=body, headers=headers)
    assert duplicate.status_code == 200
    assert duplicate.json()["status"] == "duplicate"


def test_webhook_rejects_underpayment(client, register, monkeypatch):
    owner = register()
    monkeypatch.setattr(settings, "razorpay_webhook_secret", "whsec_test_secret")
    body = json.dumps(
        {
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_under",
                        "order_id": "order_under",
                        "amount": 100,
                        "notes": {"organization_id": owner["org_id"], "plan_code": "enterprise"},
                    }
                }
            },
        }
    ).encode()
    response = client.post(
        "/api/v1/billing/webhook",
        content=body,
        headers={
            "content-type": "application/json",
            "x-razorpay-signature": _signature("whsec_test_secret", body),
            "x-razorpay-event-id": f"evt_{uuid.uuid4()}",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "amount_below_plan_price"
    assert client.get("/api/v1/billing/subscription", headers=owner["headers"]).json()["plan_code"] == "free"


def test_checkout_reports_missing_provider(client, register):
    owner = register()
    response = client.post("/api/v1/billing/checkout", json={"plan_code": "developer_pro"}, headers=owner["headers"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "billing_not_configured"
