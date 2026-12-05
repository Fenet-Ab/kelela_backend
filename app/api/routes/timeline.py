"""Case timeline routes (ownership-scoped)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response, status

from app.api.deps import (
    CurrentUser,
    DBDep,
    enforce_case_rate_limit,
    enforce_csrf,
)
from app.schemas.timeline import (
    TimelineEventCreate,
    TimelineEventListResponse,
    TimelineEventRead,
    TimelineEventUpdate,
)
from app.services import timeline_service

router = APIRouter(prefix="/incidents", tags=["case-timeline"])


@router.post(
    "/{incident_id}/timeline",
    response_model=TimelineEventRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def create_timeline_event(
    incident_id: uuid.UUID,
    payload: TimelineEventCreate,
    user: CurrentUser,
    db: DBDep,
) -> TimelineEventRead:
    event = timeline_service.create_event(
        db, user=user, incident_id=incident_id, data=payload
    )
    return TimelineEventRead.model_validate(event)


@router.get(
    "/{incident_id}/timeline",
    response_model=TimelineEventListResponse,
    dependencies=[Depends(enforce_case_rate_limit)],
)
def list_timeline_events(
    incident_id: uuid.UUID, user: CurrentUser, db: DBDep
) -> TimelineEventListResponse:
    items, total = timeline_service.list_events(
        db, user=user, incident_id=incident_id
    )
    return TimelineEventListResponse(
        items=[TimelineEventRead.model_validate(item) for item in items],
        total=total,
    )


@router.patch(
    "/{incident_id}/timeline/{event_id}",
    response_model=TimelineEventRead,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def update_timeline_event(
    incident_id: uuid.UUID,
    event_id: uuid.UUID,
    payload: TimelineEventUpdate,
    user: CurrentUser,
    db: DBDep,
) -> TimelineEventRead:
    event = timeline_service.update_event(
        db,
        user=user,
        incident_id=incident_id,
        event_id=event_id,
        data=payload,
    )
    return TimelineEventRead.model_validate(event)


@router.delete(
    "/{incident_id}/timeline/{event_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def delete_timeline_event(
    incident_id: uuid.UUID,
    event_id: uuid.UUID,
    user: CurrentUser,
    db: DBDep,
) -> Response:
    timeline_service.delete_event(
        db, user=user, incident_id=incident_id, event_id=event_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
