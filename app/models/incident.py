"""Incident model and its enumerations.

An incident is the central Kelela Case record: a private, user-controlled
container for what happened, a timeline, private notes, an evidence register,
and a prepared report.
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
    from app.models.evidence_record import EvidenceRecord
    from app.models.incident_event import IncidentEvent
    from app.models.incident_note import IncidentNote
    from app.models.user import User


class IncidentCategory(str, enum.Enum):
    THREATS = "threats"
    IMAGE_ABUSE = "image_abuse"
    IMPERSONATION = "impersonation"
    HARASSMENT = "harassment"
    DOXXING = "doxxing"
    COERCION = "coercion"
    UNCLEAR = "unclear"


class IncidentStatus(str, enum.Enum):
    NEW = "new"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    MONITORING = "monitoring"
    RESOLVED = "resolved"
    ARCHIVED = "archived"


class IncidentPriority(str, enum.Enum):
    LOW = "low"
    MODERATE = "moderate"
    ELEVATED = "elevated"


class Incident(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incidents"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    category: Mapped[IncidentCategory] = mapped_column(
        SAEnum(IncidentCategory, name="incident_category", values_callable=_enum_values),
        nullable=False,
        default=IncidentCategory.UNCLEAR,
    )
    status: Mapped[IncidentStatus] = mapped_column(
        SAEnum(IncidentStatus, name="incident_status", values_callable=_enum_values),
        nullable=False,
        default=IncidentStatus.NEW,
    )
    priority: Mapped[IncidentPriority] = mapped_column(
        SAEnum(
            IncidentPriority, name="incident_priority", values_callable=_enum_values
        ),
        nullable=False,
        default=IncidentPriority.MODERATE,
    )
    # Optional date the user believes the incident (or the first event) occurred.
    incident_date: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Optional ActionBridge snapshot. These are only stored when the user
    # explicitly chooses to create a case from an assessment. Plain strings keep
    # the case schema stable while the analysis contract evolves.
    assessment_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    digital_abuse_severity: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    physical_safety_status: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    coercion_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    response_urgency: Mapped[str | None] = mapped_column(String(16), nullable=True)
    assessment_mode: Mapped[str | None] = mapped_column(String(16), nullable=True)

    user: Mapped["User"] = relationship(back_populates="incidents")
    events: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    notes: Mapped[list["IncidentNote"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    evidence_records: Mapped[list["EvidenceRecord"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
