"""FastAPI application factory and entrypoint.

Run locally with:
    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

import logging
import time

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import (
    actionbridge,
    auth,
    evidence,
    hashes,
    health,
    incidents,
    notes,
    reports,
    telegram,
    timeline,
    users,
)
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.version import APP_VERSION

logger = logging.getLogger("kelela")


def create_app() -> FastAPI:
    configure_logging()
    settings = get_settings()

    app = FastAPI(
        title=f"{settings.app_name} API",
        description=(
            "Backend foundation for Kelela (ከለላ), a privacy-first digital "
            "protection and response platform. Phase 2: authentication, "
            "incident records, and audit foundations. Phase 3: the ActionBridge "
            "intelligence engine."
        ),
        version=APP_VERSION,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # CORS is restricted to the configured frontend origin. Wildcards are never
    # used together with credentials.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.frontend_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
        max_age=600,
    )

    register_exception_handlers(app)

    @app.middleware("http")
    async def log_requests(request: Request, call_next):  # type: ignore[no-untyped-def]
        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - started) * 1000
        # Log method, path, status, and timing only. Never log bodies, query
        # values, headers, or user content.
        logger.info(
            "%s %s -> %s (%.1fms)",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
        return response

    @app.get("/", include_in_schema=False)
    def root() -> JSONResponse:
        return JSONResponse(
            {
                "name": settings.app_name,
                "version": APP_VERSION,
                "api": settings.api_v1_prefix,
                "docs": "/docs",
            }
        )

    prefix = settings.api_v1_prefix
    app.include_router(health.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(users.router, prefix=prefix)
    app.include_router(incidents.router, prefix=prefix)
    app.include_router(timeline.router, prefix=prefix)
    app.include_router(notes.router, prefix=prefix)
    app.include_router(evidence.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)
    app.include_router(actionbridge.router, prefix=prefix)

    # Self-contained hackathon MVP endpoints (Image DNA hashes + incident
    # records). Mounted at /api so they run independently of the versioned,
    # authenticated PostgreSQL API above.
    app.include_router(hashes.router, prefix="/api")

    # Telegram ShieldBot integration. Reports its own connection state honestly
    # and runs in clearly labelled demo mode when no bot token is configured.
    app.include_router(telegram.router, prefix="/api")

    logger.info(
        "%s API %s starting in %s mode (frontend origin: %s)",
        settings.app_name,
        APP_VERSION,
        settings.app_env,
        settings.frontend_origin,
    )
    return app


app = create_app()
