"""Structured case report schemas.

The report is an organisational document the user prepares about their own
case. It never invents dates, events, facts, or legal conclusions. AI-assisted
assessment content is explicitly labelled as such; everything else is
user-provided.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.evidence_record import EvidenceType
from app.models.incident import (
    IncidentCategory,
    IncidentPriority,
    IncidentStatus,
)
from app.schemas.actionbridge import (
    AnalysisMode,
    CoercionStatus,
    DigitalAbuseSeverity,
    PhysicalSafetyStatus,
    ResponseUrgency,
    ThreatCategory,
)


class ReportGenerateRequest(BaseModel):
    """Options for generating a report.

    Private notes are excluded unless the user explicitly opts in.
    """

    include_notes: bool = False


class ReportAssessment(BaseModel):
    """The saved ActionBridge snapshot, if one was imported with consent."""

    origin: str = "ai_assisted"
    category: ThreatCategory | None = None
    digital_abuse_severity: DigitalAbuseSeverity | None = None
    physical_safety_status: PhysicalSafetyStatus | None = None
    coercion_status: CoercionStatus | None = None
    response_urgency: ResponseUrgency | None = None
    mode: AnalysisMode | None = None


class ReportTimelineItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    occurred_at: datetime | None
    occurred_known: bool
    entered_at: datetime


class ReportEvidenceItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    evidence_type: EvidenceType
    description: str
    occurred_at: datetime | None
    original_location: str | None
    sha256_hash: str | None


class ReportNoteItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    content: str
    created_at: datetime


class CaseReport(BaseModel):
    """A structured, renderable report. Never a legal document."""

    case_reference: str
    generated_at: datetime
    title: str
    category: IncidentCategory
    status: IncidentStatus
    priority: IncidentPriority
    incident_date: datetime | None
    created_at: datetime
    updated_at: datetime
    assessment: ReportAssessment | None
    description: str
    timeline: list[ReportTimelineItem]
    evidence: list[ReportEvidenceItem]
    notes: list[ReportNoteItem]
    notes_included: bool
    disclaimer: str
    limitations: list[str]
