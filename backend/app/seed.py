"""Reference data seeding: subscription plans and feature flags."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import FeatureFlag, Plan

PLANS = [
    {
        "code": "free",
        "name": "Free",
        "price_inr_monthly": 0,
        "scan_quota_monthly": 5,
        "seat_limit": 3,
        "features": ["Passive web assessment", "Core vulnerability workflow", "1 project"],
        "sort_order": 1,
    },
    {
        "code": "developer_pro",
        "name": "Developer Pro",
        "price_inr_monthly": 1499,
        "scan_quota_monthly": 50,
        "seat_limit": 5,
        "features": ["SAST + SCA", "API security", "AI assistant", "PDF reports"],
        "sort_order": 2,
    },
    {
        "code": "startup",
        "name": "Startup",
        "price_inr_monthly": 5999,
        "scan_quota_monthly": 300,
        "seat_limit": 20,
        "features": ["Mobile app analysis", "Scheduled assessments", "Webhooks", "Priority support"],
        "sort_order": 3,
    },
    {
        "code": "enterprise",
        "name": "Enterprise",
        "price_inr_monthly": 24999,
        "scan_quota_monthly": 2000,
        "seat_limit": 200,
        "features": ["SSO", "Audit exports", "Custom retention", "Dedicated support", "SLA"],
        "sort_order": 4,
    },
]

FLAGS = [
    ("ai_assistant", "Conversational AI security assistant", True),
    ("mobile_analysis", "MobSF-backed mobile application analysis", True),
    ("scheduled_scans", "Recurring assessment schedules", True),
    ("billing_checkout", "Paid plan checkout via payment provider", False),
]


def seed_reference_data(db: Session) -> None:
    for item in PLANS:
        plan = db.get(Plan, item["code"])
        if plan is None:
            db.add(Plan(**item))
        else:
            for key, value in item.items():
                setattr(plan, key, value)
    for key, description, enabled in FLAGS:
        if db.get(FeatureFlag, key) is None:
            db.add(FeatureFlag(key=key, description=description, enabled=enabled))
    db.commit()
