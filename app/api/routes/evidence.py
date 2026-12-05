"""Evidence register routes (metadata only).

This register never accepts or stores the original evidence files. There is
deliberately no upload endpoint. Records only organise metadata the user keeps
separately.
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
from app.schemas.evidence import (
    EvidenceCreate,
    EvidenceListResponse,
    EvidenceRead,
    EvidenceUpdate,
)
from app.services import evidence_service

router = APIRouter(prefix="/incidents", tags=["case-evidence"])


@router.post(
    "/{incident_id}/evidence",
    response_model=EvidenceRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def create_evidence(
    incident_id: uuid.UUID,
    payload: EvidenceCreate,
    user: CurrentUser,
    db: DBDep,
) -> EvidenceRead:
    record = evidence_service.create_evidence(
        db, user=user, incident_id=incident_id, data=payload
    )
    return EvidenceRead.model_validate(record)


@router.get(
    "/{incident_id}/evidence",
    response_model=EvidenceListResponse,
    dependencies=[Depends(enforce_case_rate_limit)],
)
def list_evidence(
    incident_id: uuid.UUID, user: CurrentUser, db: DBDep
) -> EvidenceListResponse:
    items, total = evidence_service.list_evidence(
        db, user=user, incident_id=incident_id
    )
    return EvidenceListResponse(
        items=[EvidenceRead.model_validate(item) for item in items],
        total=total,
    )


@router.patch(
    "/{incident_id}/evidence/{evidence_id}",
    response_model=EvidenceRead,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def update_evidence(
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    payload: EvidenceUpdate,
    user: CurrentUser,
    db: DBDep,
) -> EvidenceRead:
    record = evidence_service.update_evidence(
        db,
        user=user,
        incident_id=incident_id,
        evidence_id=evidence_id,
        data=payload,
    )
    return EvidenceRead.model_validate(record)


@router.delete(
    "/{incident_id}/evidence/{evidence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def delete_evidence(
    incident_id: uuid.UUID,
    evidence_id: uuid.UUID,
    user: CurrentUser,
    db: DBDep,
) -> Response:
    evidence_service.delete_evidence(
        db, user=user, incident_id=incident_id, evidence_id=evidence_id
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
