"""Audit event recording.

Only non-sensitive facts are recorded: who, what type of action, and which
resource. Incident descriptions, passwords, tokens, and raw evidence are never
written to audit events.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session as SASession

from app.models.audit_event import AuditEvent


def record_event(
    db: SASession,
    *,
    event_type: str,
    user_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | str | None = None,
) -> AuditEvent:
    """Add an audit event to the session (committed by the caller)."""
    event = AuditEvent(
        user_id=user_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
    )
    db.add(event)
    db.flush()
    return event
