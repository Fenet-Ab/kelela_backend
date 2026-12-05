"""Case report routes.

``POST /incidents/{id}/report`` builds a preview. Nothing is persisted, shared,
or audited, and private notes are included only if the user opts in.

``POST /incidents/{id}/report/export`` builds the same report for export and
records a non-sensitive ``report.exported`` audit event. Export never shares
the report with anyone; delivery is always a separate, user-initiated action
in the client.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends

from app.api.deps import (
    CurrentUser,
    DBDep,
    enforce_case_rate_limit,
    enforce_csrf,
)
from app.schemas.report import CaseReport, ReportGenerateRequest
from app.services import report_service

router = APIRouter(prefix="/incidents", tags=["case-report"])


@router.post(
    "/{incident_id}/report",
    response_model=CaseReport,
    dependencies=[Depends(enforce_case_rate_limit)],
)
def generate_case_report(
    incident_id: uuid.UUID,
    payload: ReportGenerateRequest,
    user: CurrentUser,
    db: DBDep,
) -> CaseReport:
    return report_service.build_report(
        db,
        user=user,
        incident_id=incident_id,
        include_notes=payload.include_notes,
    )


@router.post(
    "/{incident_id}/report/export",
    response_model=CaseReport,
    dependencies=[Depends(enforce_csrf), Depends(enforce_case_rate_limit)],
)
def export_case_report(
    incident_id: uuid.UUID,
    payload: ReportGenerateRequest,
    user: CurrentUser,
    db: DBDep,
) -> CaseReport:
    return report_service.export_report(
        db,
        user=user,
        incident_id=incident_id,
        include_notes=payload.include_notes,
    )
