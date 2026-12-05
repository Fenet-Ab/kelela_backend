"""Evidence register request/response schemas (metadata only).

No file-upload schema exists: Kelela does not accept or store the original
evidence files in this phase.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.evidence_record import EvidenceType

_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


class EvidenceCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    evidence_type: EvidenceType = EvidenceType.OTHER
    description: str = Field(default="", max_length=5000)
    occurred_at: datetime | None = None
    timeline_event_id: uuid.UUID | None = None
    original_location: str | None = Field(default=None, max_length=255)
    sha256_hash: str | None = None

    @field_validator("title")
    @classmethod
    def _clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("An evidence title is required.")
        return cleaned

    @field_validator("original_location")
    @classmethod
    def _clean_location(cls, value: str | None) -> str | None:
        return _clean_optional(value)

    @field_validator("sha256_hash")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        cleaned = _clean_optional(value)
        if cleaned is None:
            return None
        if not _SHA256_RE.match(cleaned):
            raise ValueError(
                "A hash must be 64 hexadecimal characters (a SHA-256 digest)."
            )
        return cleaned.lower()


class EvidenceUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    evidence_type: EvidenceType | None = None
    description: str | None = Field(default=None, max_length=5000)
    occurred_at: datetime | None = None
    timeline_event_id: uuid.UUID | None = None
    original_location: str | None = Field(default=None, max_length=255)
    sha256_hash: str | None = None

    @field_validator("title")
    @classmethod
    def _clean_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("An evidence title is required.")
        return cleaned

    @field_validator("original_location")
    @classmethod
    def _clean_location(cls, value: str | None) -> str | None:
        return _clean_optional(value)

    @field_validator("sha256_hash")
    @classmethod
    def _validate_hash(cls, value: str | None) -> str | None:
        cleaned = _clean_optional(value)
        if cleaned is None:
            return None
        if not _SHA256_RE.match(cleaned):
            raise ValueError(
                "A hash must be 64 hexadecimal characters (a SHA-256 digest)."
            )
        return cleaned.lower()


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    user_id: uuid.UUID
    title: str
    evidence_type: EvidenceType
    description: str
    occurred_at: datetime | None
    timeline_event_id: uuid.UUID | None
    original_location: str | None
    sha256_hash: str | None
    created_at: datetime
    updated_at: datetime


class EvidenceListResponse(BaseModel):
    items: list[EvidenceRead]
    total: int
