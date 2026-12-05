"""Evidence register service (metadata only).

Kelela never uploads, copies, or retains the original evidence files in this
phase. This service only organises metadata the user keeps separately: a title,
a type, a short description, the date the user believes the record was made,
an optional reference to where the original is kept, and an optional SHA-256
hash.

Ownership is enforced by resolving the incident first, so a request against
another user's case returns 404 exactly like the case itself would.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session as SASession

from app.core.exceptions import NotFoundError, ValidationError
from app.models.evidence_record import EvidenceRecord
from app.models.incident_event import IncidentEvent
from app.models.user import User
from app.schemas.evidence import EvidenceCreate, EvidenceUpdate
from app.services import incident_service


def _validate_timeline_event(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    timeline_event_id: uuid.UUID | None,
) -> None:
    """Ensure an optional timeline link belongs to the same owned case."""
    if timeline_event_id is None:
        return
    event = db.scalar(
        select(IncidentEvent).where(
            IncidentEvent.id == timeline_event_id,
            IncidentEvent.incident_id == incident_id,
            IncidentEvent.user_id == user.id,
        )
    )
    if event is None:
        raise ValidationError(
            "The linked timeline event does not exist in this case."
        )


def _get_owned_evidence(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
) -> EvidenceRecord:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    record = db.scalar(
        select(EvidenceRecord).where(
            EvidenceRecord.id == evidence_id,
            EvidenceRecord.incident_id == incident_id,
            EvidenceRecord.user_id == user.id,
        )
    )
    if record is None:
        raise NotFoundError("Evidence record not found.")
    return record


def list_evidence(
    db: SASession, *, user: User, incident_id: uuid.UUID
) -> tuple[list[EvidenceRecord], int]:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    records = list(
        db.scalars(
            select(EvidenceRecord)
            .where(
                EvidenceRecord.incident_id == incident_id,
                EvidenceRecord.user_id == user.id,
            )
            .order_by(EvidenceRecord.created_at.desc())
        )
    )
    return records, len(records)


def create_evidence(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    data: EvidenceCreate,
) -> EvidenceRecord:
    incident_service.get_incident(db, user=user, incident_id=incident_id)
    _validate_timeline_event(
        db,
        user=user,
        incident_id=incident_id,
        timeline_event_id=data.timeline_event_id,
    )
    record = EvidenceRecord(
        incident_id=incident_id,
        user_id=user.id,
        title=data.title,
        evidence_type=data.evidence_type,
        description=data.description,
        occurred_at=data.occurred_at,
        timeline_event_id=data.timeline_event_id,
        original_location=data.original_location,
        sha256_hash=data.sha256_hash,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def update_evidence(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    data: EvidenceUpdate,
) -> EvidenceRecord:
    record = _get_owned_evidence(
        db, user=user, incident_id=incident_id, evidence_id=evidence_id
    )
    changes = data.model_dump(exclude_unset=True)
    if "timeline_event_id" in changes:
        _validate_timeline_event(
            db,
            user=user,
            incident_id=incident_id,
            timeline_event_id=changes["timeline_event_id"],
        )
        record.timeline_event_id = changes["timeline_event_id"]
    for field in (
        "title",
        "evidence_type",
        "description",
        "original_location",
        "sha256_hash",
    ):
        if changes.get(field) is not None:
            setattr(record, field, changes[field])
    if "occurred_at" in changes:
        record.occurred_at = changes["occurred_at"]

    db.commit()
    db.refresh(record)
    return record


def delete_evidence(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
) -> None:
    record = _get_owned_evidence(
        db, user=user, incident_id=incident_id, evidence_id=evidence_id
    )
    db.delete(record)
    db.commit()
