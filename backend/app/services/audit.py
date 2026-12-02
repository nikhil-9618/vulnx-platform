"""Append-only audit logging used by every mutating endpoint."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.deps import client_ip
from app.models import AuditLog, User


def record_audit(
    db: Session,
    *,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    organization_id: str | None = None,
    actor: User | None = None,
    actor_email: str | None = None,
    metadata: dict[str, Any] | None = None,
    request: Request | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else actor_email,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        metadata_json=metadata or {},
        ip_address=client_ip(request) if request else None,
        user_agent=(request.headers.get("user-agent", "")[:300] if request else None),
        request_id=(getattr(request.state, "request_id", None) if request else None),
    )
    db.add(entry)
    return entry

