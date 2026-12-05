"""Shared FastAPI dependencies: authentication, CSRF, cookies, rate limiting.

Session model
-------------
Authentication uses an opaque session identifier stored in an HttpOnly cookie.
Only a SHA-256 hash of that identifier exists in the database, so a database
leak alone cannot be replayed as a login. A second, readable CSRF cookie works
with the ``X-CSRF-Token`` header (double-submit) for state-changing requests.
"""

from __future__ import annotations

from typing import Annotated
from urllib.parse import urlparse

from fastapi import Depends, Request, Response
from sqlalchemy.orm import Session as SASession

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, PermissionDeniedError
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import constant_time_compare
from app.db.session import get_db
from app.models.user import User
from app.models.user_session import UserSession
from app.services import auth_service

SettingsDep = Annotated[Settings, Depends(get_settings)]
DBDep = Annotated[SASession, Depends(get_db)]

_rate_limiters: dict[str, SlidingWindowRateLimiter] = {}


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #
def set_auth_cookies(
    response: Response,
    settings: Settings,
    *,
    session_token: str,
    csrf_token: str,
) -> None:
    max_age = settings.session_max_age_seconds
    common = {
        "max_age": max_age,
        "secure": settings.cookie_secure_effective,
        "samesite": settings.cookie_samesite,
        "path": "/",
    }
    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_token,
        httponly=True,
        **common,
    )
    # CSRF token must be readable by the frontend to echo it in a header.
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        **common,
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(settings.session_cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")


# --------------------------------------------------------------------------- #
# Origin / CSRF
# --------------------------------------------------------------------------- #
def _request_origin(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin:
        return origin.rstrip("/")

    referer = request.headers.get("referer")
    if referer:
        parsed = urlparse(referer)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"

    return None


def verify_origin(
    request: Request, settings: SettingsDep
) -> None:
    """Reject state-changing requests whose Origin is not the trusted frontend."""
    expected = settings.frontend_origin.rstrip("/")
    actual = _request_origin(request)
    if actual is None or actual != expected:
        raise PermissionDeniedError("Request origin is not allowed.")


def enforce_csrf(request: Request, settings: SettingsDep) -> None:
    """Origin check plus double-submit CSRF-token validation."""
    verify_origin(request, settings)

    cookie_token = request.cookies.get(settings.csrf_cookie_name, "")
    header_token = request.headers.get("x-csrf-token", "")
    if (
        not cookie_token
        or not header_token
        or not constant_time_compare(cookie_token, header_token)
    ):
        raise PermissionDeniedError("CSRF validation failed.")


# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #
def get_client_ip(request: Request) -> str:
    # Only the direct peer address is trusted; proxy headers are not honoured
    # until a trusted-proxy configuration exists.
    return request.client.host if request.client else "unknown"


def enforce_auth_rate_limit(
    request: Request, settings: SettingsDep
) -> None:
    if not settings.rate_limit_enabled:
        return

    scope = request.url.path
    limiter = _rate_limiters.get(scope)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            settings.auth_rate_limit_requests,
            settings.auth_rate_limit_window_seconds,
        )
        _rate_limiters[scope] = limiter
    limiter.check(get_client_ip(request))


def reset_rate_limiters() -> None:
    """Clear rate-limit state. Used by tests."""
    _rate_limiters.clear()


def enforce_actionbridge_rate_limit(
    request: Request, settings: SettingsDep
) -> None:
    """Throttle analysis requests by client IP (abuse/cost protection)."""
    if not settings.rate_limit_enabled:
        return

    scope = request.url.path
    limiter = _rate_limiters.get(scope)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            settings.actionbridge_rate_limit_requests,
            settings.actionbridge_rate_limit_window_seconds,
        )
        _rate_limiters[scope] = limiter
    limiter.check(get_client_ip(request))


def enforce_case_rate_limit(request: Request, settings: SettingsDep) -> None:
    """Light per-client throttle for case-management endpoints.

    Cases are already owner-scoped; this only bounds request storms per client.
    """
    if not settings.rate_limit_enabled:
        return

    scope = request.url.path
    limiter = _rate_limiters.get(scope)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            settings.case_rate_limit_requests,
            settings.case_rate_limit_window_seconds,
        )
        _rate_limiters[scope] = limiter
    limiter.check(get_client_ip(request))


# --------------------------------------------------------------------------- #
# Authentication
# --------------------------------------------------------------------------- #
def get_current_session(
    request: Request, db: DBDep, settings: SettingsDep
) -> UserSession:
    raw_token = request.cookies.get(settings.session_cookie_name)
    session = auth_service.resolve_session(db, raw_token)
    if session is None:
        raise AuthenticationError("Authentication is required.")
    return session


def get_current_user(
    db: DBDep, session: Annotated[UserSession, Depends(get_current_session)]
) -> User:
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("Authentication is required.")
    return user


CurrentSession = Annotated[UserSession, Depends(get_current_session)]
CurrentUser = Annotated[User, Depends(get_current_user)]
