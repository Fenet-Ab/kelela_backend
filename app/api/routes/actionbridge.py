"""ActionBridge analysis route.

Privacy: the description is handled in memory only. It is never written to the
database and never included in an audit event or a log line.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import (
    SettingsDep,
    enforce_actionbridge_rate_limit,
    verify_origin,
)
from app.schemas.actionbridge import (
    ActionBridgeAnalysis,
    ActionBridgeAnalyzeRequest,
)
from app.services import actionbridge

router = APIRouter(prefix="/actionbridge", tags=["actionbridge"])


@router.post(
    "/analyze",
    response_model=ActionBridgeAnalysis,
    dependencies=[
        Depends(verify_origin),
        Depends(enforce_actionbridge_rate_limit),
    ],
)
def analyze(
    payload: ActionBridgeAnalyzeRequest, settings: SettingsDep
) -> ActionBridgeAnalysis:
    """Analyse a described concern and return cautious, prioritised guidance.

    Deliberately unauthenticated so a person in distress is not required to
    create an account first. Abuse is bounded by origin validation, an IP rate
    limit, and a maximum description length instead.
    """
    return actionbridge.analyze(payload, settings=settings)
