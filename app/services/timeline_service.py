"""Timeline service with strict ownership enforcement.

The incident is always resolved through ``incident_service.get_incident``
first, so a timeline request for another user's incident returns 404 exactly
like the incident itself would.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as SASession

from app.core.exceptions import NotFoundError
from app.models.incident_event import IncidentEvent
from app.models.user import User
from app.schemas.timeline import TimelineEventCreate, TimelineEventUpdate
from app.services import incident_service


def _get_owned_event(
    db: SASession, *, user: User, incident_id: uuid.UUID, event_id: uuid.UUID
) -> IncidentEvent:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    event = db.scalar(
        select(IncidentEvent).where(
            IncidentEvent.id == event_id,
            IncidentEvent.incident_id == incident_id,
            IncidentEvent.user_id == user.id,
        )
    )
    if event is None:
        raise NotFoundError("Timeline event not found.")
    return event


def list_events(
    db: SASession, *, user: User, incident_id: uuid.UUID
) -> tuple[list[IncidentEvent], int]:
    """Return events in chronological order.

    Events with a known date come first, ordered by that date. Events with an
    unknown date follow, ordered by when they were entered. Dates are never
    invented, so unknown events are not silently dated.
    """
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    events = list(
        db.scalars(
            select(IncidentEvent)
            .where(
                IncidentEvent.incident_id == incident_id,
                IncidentEvent.user_id == user.id,
            )
            .order_by(
                IncidentEvent.occurred_at.asc().nulls_last(),
                IncidentEvent.created_at.asc(),
            )
        )
    )
    return events, len(events)


def create_event(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    data: TimelineEventCreate,
) -> IncidentEvent:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    event = IncidentEvent(
        incident_id=incident_id,
        user_id=user.id,
        title=data.title,
        description=data.description,
        occurred_at=data.occurred_at,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def update_event(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    event_id: uuid.UUID,
    data: TimelineEventUpdate,
) -> IncidentEvent:
    event = _get_owned_event(
        db, user=user, incident_id=incident_id, event_id=event_id
    )
    changes = data.model_dump(exclude_unset=True)
    if changes.get("title") is not None:
        event.title = changes["title"]
    if changes.get("description") is not None:
        event.description = changes["description"]
    if "occurred_at" in changes:
        event.occurred_at = changes["occurred_at"]

    db.commit()
    db.refresh(event)
    return event


def delete_event(
    db: SASession, *, user: User, incident_id: uuid.UUID, event_id: uuid.UUID
) -> None:
    event = _get_owned_event(
        db, user=user, incident_id=incident_id, event_id=event_id
    )
    db.delete(event)
    db.commit()
