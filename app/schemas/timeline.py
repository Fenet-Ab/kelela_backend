"""Timeline event request/response schemas.

``occurred_at`` is the date the user believes the event happened and is
optional (an unknown date is allowed). The entry date is always ``created_at``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TimelineEventCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    occurred_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def _clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("An event title is required.")
        return cleaned


class TimelineEventUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    occurred_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def _clean_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("An event title is required.")
        return cleaned


class TimelineEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    user_id: uuid.UUID
    title: str
    description: str
    occurred_at: datetime | None
    created_at: datetime
    updated_at: datetime


class TimelineEventListResponse(BaseModel):
    items: list[TimelineEventRead]
    total: int
