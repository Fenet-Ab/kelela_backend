"""Evidence register model (metadata only).

Phase 4 implements an *evidence register*, not evidence storage. Kelela does
not upload, copy, or retain the original files. A record here only organises
information the user keeps separately: a title, a type, a short description,
the date the user believes the record was created or received, an optional
reference to where the original is kept, and an optional SHA-256 hash.

An integrity hash is not proof of authenticity, ownership, or legal
admissibility, and no such guarantee is made. ``verification_status`` exists
only to record that nothing here has been verified by Kelela.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.user import _enum_values

if TYPE_CHECKING:
    from app.models.incident import Incident


class EvidenceType(str, enum.Enum):
    SCREENSHOT = "screenshot"
    MESSAGE_EXPORT = "message_export"
    AUDIO = "audio"
    DOCUMENT = "document"
    LINK = "link"
    NOTE = "note"
    OTHER = "other"


class VerificationStatus(str, enum.Enum):
    UNVERIFIED = "unverified"


class EvidenceRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "evidence_records"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_type: Mapped[EvidenceType] = mapped_column(
        SAEnum(EvidenceType, name="evidence_type", values_callable=_enum_values),
        nullable=False,
        default=EvidenceType.OTHER,
    )
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Date the user believes the record was created or received. Optional.
    occurred_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Optional link to a timeline event in the same case.
    timeline_event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incident_events.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    # Optional user-entered reference to where the original is kept.
    original_location: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Optional SHA-256 hex digest. Not a signature and not proof of anything.
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verification_status: Mapped[VerificationStatus] = mapped_column(
        SAEnum(
            VerificationStatus,
            name="verification_status",
            values_callable=_enum_values,
        ),
        nullable=False,
        default=VerificationStatus.UNVERIFIED,
    )

    incident: Mapped["Incident"] = relationship(back_populates="evidence_records")
