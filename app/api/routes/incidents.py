"""Incident management routes (ownership-scoped)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.deps import CurrentUser, DBDep, enforce_csrf
from app.models.incident import IncidentCategory, IncidentStatus
from app.schemas.incident import (
    IncidentCreate,
    IncidentListResponse,
    IncidentRead,
    IncidentUpdate,
)
from app.services import incident_service

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.post(
    "",
    response_model=IncidentRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_csrf)],
)
def create_incident(
    payload: IncidentCreate, user: CurrentUser, db: DBDep
) -> IncidentRead:
    incident = incident_service.create_incident(db, user=user, data=payload)
    return IncidentRead.model_validate(incident)


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    user: CurrentUser,
    db: DBDep,
    category: IncidentCategory | None = None,
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> IncidentListResponse:
    items, total = incident_service.list_incidents(
        db,
        user=user,
        category=category,
        status=status_filter,
        search=q,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        items=[IncidentRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{incident_id}", response_model=IncidentRead)
def get_incident(
    incident_id: uuid.UUID, user: CurrentUser, db: DBDep
) -> IncidentRead:
    incident = incident_service.get_incident(db, user=user, incident_id=incident_id)
    return IncidentRead.model_validate(incident)


@router.patch(
    "/{incident_id}",
    response_model=IncidentRead,
    dependencies=[Depends(enforce_csrf)],
)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    user: CurrentUser,
    db: DBDep,
) -> IncidentRead:
    incident = incident_service.update_incident(
        db, user=user, incident_id=incident_id, data=payload
    )
    return IncidentRead.model_validate(incident)


@router.delete(
    "/{incident_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(enforce_csrf)],
)
def delete_incident(
    incident_id: uuid.UUID, user: CurrentUser, db: DBDep
) -> Response:
    incident_service.delete_incident(db, user=user, incident_id=incident_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
