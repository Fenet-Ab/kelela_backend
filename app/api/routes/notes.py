"""Private note routes (ownership-scoped).

Notes are private to the authenticated owner and never appear in a general
listing. They are excluded from a case report unless the user explicitly opts
in when generating that report.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Response, status

from app.api.deps import (
    CurrentUser,
    DBDep,
    enforce_case_rate_limit,
    enforce_csrf,
)
from app.schemas.note import (
    NoteCreate,
    NoteListResponse,
    NoteRead,
    NoteUpdate,
)
from app.services import note_service

router = APIRouter(prefix="/incidents", tags=["case-notes"])


@router.post(
    "/{incident_id}/notes",
    response_model=NoteRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def create_note(
    incident_id: uuid.UUID,
    payload: NoteCreate,
    user: CurrentUser,
    db: DBDep,
) -> NoteRead:
    note = note_service.create_note(
        db, user=user, incident_id=incident_id, data=payload
    )
    return NoteRead.model_validate(note)


@router.get(
    "/{incident_id}/notes",
    response_model=NoteListResponse,
    dependencies=[Depends(enforce_case_rate_limit)],
)
def list_notes(
    incident_id: uuid.UUID, user: CurrentUser, db: DBDep
) -> NoteListResponse:
    items, total = note_service.list_notes(
        db, user=user, incident_id=incident_id
    )
    return NoteListResponse(
        items=[NoteRead.model_validate(item) for item in items], total=total
    )


@router.patch(
    "/{incident_id}/notes/{note_id}",
    response_model=NoteRead,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def update_note(
    incident_id: uuid.UUID,
    note_id: uuid.UUID,
    payload: NoteUpdate,
    user: CurrentUser,
    db: DBDep,
) -> NoteRead:
    note = note_service.update_note(
        db,
        user=user,
        incident_id=incident_id,
        note_id=note_id,
        data=payload,
    )
    return NoteRead.model_validate(note)


@router.delete(
    "/{incident_id}/notes/{note_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def delete_note(
    incident_id: uuid.UUID,
    note_id: uuid.UUID,
    user: CurrentUser,
    db: DBDep,
) -> Response:
    note_service.delete_note(
        db, user=user, incident_id=incident_id, note_id=note_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
