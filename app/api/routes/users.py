"""User self-service routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import CurrentUser, DBDep, enforce_csrf
from app.schemas.user import UserPublic, UserUpdate
from app.services import audit_service

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserPublic)
def get_me(user: CurrentUser) -> UserPublic:
    return UserPublic.model_validate(user)


@router.patch(
    "/me",
    response_model=UserPublic,
    dependencies=[Depends(enforce_csrf)],
)
def update_me(payload: UserUpdate, user: CurrentUser, db: DBDep) -> UserPublic:
    if payload.display_name is not None:
        user.display_name = payload.display_name

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="user.updated",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    db.refresh(user)
    return UserPublic.model_validate(user)
