"""Incident management services with strict ownership enforcement."""

from __future__ import annotations

import enum
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session as SASession

from app.core.exceptions import NotFoundError
from app.models.incident import (
    Incident,
    IncidentCategory,
    IncidentStatus,
)
from app.models.user import User
from app.schemas.incident import IncidentCreate, IncidentUpdate
from app.services import audit_service


def _enum_value(value: enum.Enum | None) -> str | None:
    """Store a str-enum's plain value in the snapshot string columns."""
    if value is None:
        return None
    return str(value.value) if isinstance(value, enum.Enum) else str(value)


def create_incident(
    db: SASession, *, user: User, data: IncidentCreate
) -> Incident:
    incident = Incident(
        user_id=user.id,
        title=data.title.strip(),
        description=data.description,
        category=data.category,
        status=data.status,
        priority=data.priority,
        incident_date=data.incident_date,
        assessment_category=_enum_value(data.assessment_category),
        digital_abuse_severity=_enum_value(data.digital_abuse_severity),
        physical_safety_status=_enum_value(data.physical_safety_status),
        coercion_status=_enum_value(data.coercion_status),
        response_urgency=_enum_value(data.response_urgency),
        assessment_mode=_enum_value(data.assessment_mode),
    )
    db.add(incident)
    db.flush()

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="incident.created",
        resource_type="incident",
        resource_id=incident.id,
    )
    db.commit()
    db.refresh(incident)
    return incident


def list_incidents(
    db: SASession,
    *,
    user: User,
    category: IncidentCategory | None = None,
    status: IncidentStatus | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Incident], int]:
    filters = [Incident.user_id == user.id]
    if category is not None:
        filters.append(Incident.category == category)
    if status is not None:
        filters.append(Incident.status == status)
    if search:
        filters.append(Incident.title.ilike(f"%{search.strip()}%"))

    total = db.scalar(
        select(func.count()).select_from(Incident).where(*filters)
    )
    items = list(
        db.scalars(
            select(Incident)
            .where(*filters)
            .order_by(Incident.updated_at.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, int(total or 0)


def get_incident(
    db: SASession, *, user: User, incident_id: uuid.UUID
) -> Incident:
    """Return one incident owned by ``user`` or raise ``NotFoundError``.

    A 404 is returned for incidents that exist but belong to someone else, so
    the API never discloses their existence.
    """
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id, Incident.user_id == user.id
        )
    )
    if incident is None:
        raise NotFoundError("Incident not found.")
    return incident


def update_incident(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    data: IncidentUpdate,
) -> Incident:
    incident = get_incident(db, user=user, incident_id=incident_id)

    changes = data.model_dump(exclude_unset=True)
    if "title" in changes and changes["title"] is not None:
        incident.title = changes["title"].strip()
    if "description" in changes and changes["description"] is not None:
        incident.description = changes["description"]
    if "category" in changes and changes["category"] is not None:
        incident.category = changes["category"]
    if "status" in changes and changes["status"] is not None:
        incident.status = changes["status"]
    if "priority" in changes and changes["priority"] is not None:
        incident.priority = changes["priority"]
    if "incident_date" in changes:
        incident.incident_date = changes["incident_date"]

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="incident.updated",
        resource_type="incident",
        resource_id=incident.id,
    )
    db.commit()
    db.refresh(incident)
    return incident


def delete_incident(
    db: SASession, *, user: User, incident_id: uuid.UUID
) -> None:
    incident = get_incident(db, user=user, incident_id=incident_id)

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="incident.deleted",
        resource_type="incident",
        resource_id=incident.id,
    )
    db.delete(incident)
    db.commit()
