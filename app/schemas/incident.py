"""Incident (case) request/response schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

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


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=10000)
    category: IncidentCategory = IncidentCategory.UNCLEAR
    status: IncidentStatus = IncidentStatus.NEW
    priority: IncidentPriority = IncidentPriority.MODERATE
    incident_date: datetime | None = None

    # Optional ActionBridge snapshot. Only sent when the user explicitly chose
    # to create a case from an assessment.
    assessment_category: ThreatCategory | None = None
    digital_abuse_severity: DigitalAbuseSeverity | None = None
    physical_safety_status: PhysicalSafetyStatus | None = None
    coercion_status: CoercionStatus | None = None
    response_urgency: ResponseUrgency | None = None
    assessment_mode: AnalysisMode | None = None


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    category: IncidentCategory | None = None
    status: IncidentStatus | None = None
    priority: IncidentPriority | None = None
    incident_date: datetime | None = None


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    title: str
    description: str
    category: IncidentCategory
    status: IncidentStatus
    priority: IncidentPriority
    incident_date: datetime | None
    assessment_category: ThreatCategory | None
    digital_abuse_severity: DigitalAbuseSeverity | None
    physical_safety_status: PhysicalSafetyStatus | None
    coercion_status: CoercionStatus | None
    response_urgency: ResponseUrgency | None
    assessment_mode: AnalysisMode | None
    created_at: datetime
    updated_at: datetime


class IncidentListResponse(BaseModel):
    items: list[IncidentRead]
    total: int
    limit: int
    offset: int
