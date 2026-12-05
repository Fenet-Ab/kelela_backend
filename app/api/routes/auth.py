"""Authentication routes: register, login, logout, current user."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.deps import (
    CurrentSession,
    CurrentUser,
    DBDep,
    SettingsDep,
    clear_auth_cookies,
    enforce_csrf,
    enforce_auth_rate_limit,
    get_client_ip,
    set_auth_cookies,
    verify_origin,
)
from app.core.exceptions import AuthenticationError
from app.core.security import generate_csrf_token
from app.schemas.auth import LoginRequest, RegisterRequest
from app.schemas.user import UserPublic
from app.services import auth_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=UserPublic,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_origin), Depends(enforce_auth_rate_limit)],
)
def register(payload: RegisterRequest, db: DBDep) -> UserPublic:
    user = auth_service.register_user(
        db,
        email=payload.email,
        password=payload.password,
        display_name=payload.display_name,
    )
    return UserPublic.model_validate(user)


@router.post(
    "/login",
    response_model=UserPublic,
    dependencies=[Depends(verify_origin), Depends(enforce_auth_rate_limit)],
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DBDep,
    settings: SettingsDep,
) -> UserPublic:
    user = auth_service.authenticate_user(
        db, email=payload.email, password=payload.password
    )
    if user is None:
        # Generic message: does not reveal whether the email is registered.
        raise AuthenticationError("Invalid email or password.")

    raw_token, _ = auth_service.create_session(
        db,
        user=user,
        user_agent=request.headers.get("user-agent"),
        ip_address=get_client_ip(request),
    )
    set_auth_cookies(
        response,
        settings,
        session_token=raw_token,
        csrf_token=generate_csrf_token(),
    )
    return UserPublic.model_validate(user)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(enforce_csrf)],
)
def logout(
    response: Response,
    db: DBDep,
    settings: SettingsDep,
    session: CurrentSession,
) -> Response:
    auth_service.revoke_session(db, session)
    clear_auth_cookies(response, settings)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserPublic)
def read_current_user(user: CurrentUser) -> UserPublic:
    return UserPublic.model_validate(user)
