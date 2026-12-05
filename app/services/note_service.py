"""Private note service with strict ownership enforcement.

Notes are private to their author and never appear in general listings.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as SASession

from app.core.exceptions import NotFoundError
from app.models.incident_note import IncidentNote
from app.models.user import User
from app.schemas.note import NoteCreate, NoteUpdate
from app.services import incident_service


def _get_owned_note(
    db: SASession, *, user: User, incident_id: uuid.UUID, note_id: uuid.UUID
) -> IncidentNote:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    note = db.scalar(
        select(IncidentNote).where(
            IncidentNote.id == note_id,
            IncidentNote.incident_id == incident_id,
            IncidentNote.user_id == user.id,
        )
    )
    if note is None:
        raise NotFoundError("Note not found.")
    return note


def list_notes(
    db: SASession, *, user: User, incident_id: uuid.UUID
) -> tuple[list[IncidentNote], int]:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    notes = list(
        db.scalars(
            select(IncidentNote)
            .where(
                IncidentNote.incident_id == incident_id,
                IncidentNote.user_id == user.id,
            )
            .order_by(IncidentNote.created_at.desc())
        )
    )
    return notes, len(notes)


def create_note(
    db: SASession, *, user: User, incident_id: uuid.UUID, data: NoteCreate
) -> IncidentNote:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    note = IncidentNote(
        incident_id=incident_id, user_id=user.id, content=data.content
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


def update_note(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    note_id: uuid.UUID,
    data: NoteUpdate,
) -> IncidentNote:
    note = _get_owned_note(
        db, user=user, incident_id=incident_id, note_id=note_id
    )
    note.content = data.content
    db.commit()
    db.refresh(note)
    return note


def delete_note(
    db: SASession, *, user: User, incident_id: uuid.UUID, note_id: uuid.UUID
) -> None:
    note = _get_owned_note(
        db, user=user, incident_id=incident_id, note_id=note_id
    )
    db.delete(note)
    db.commit()
