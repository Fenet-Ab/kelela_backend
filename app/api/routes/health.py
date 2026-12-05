"""Health and readiness endpoint."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from app.api.deps import DBDep, SettingsDep
from app.core.version import APP_VERSION
from app.schemas.common import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health(db: DBDep, settings: SettingsDep) -> HealthResponse:
    """Report application status and database connectivity.

    Exposes no credentials, hostnames, or infrastructure details.
    """
    database_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - any failure means unavailable
        database_ok = False

    return HealthResponse(
        status="ok" if database_ok else "degraded",
        app=settings.app_name,
        environment=settings.app_env,
        version=APP_VERSION,
        database="ok" if database_ok else "unavailable",
    )
