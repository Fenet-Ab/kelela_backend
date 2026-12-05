"""Authentication and session services."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session as SASession

from app.core.config import get_settings
from app.core.exceptions import ConflictError
from app.core.security import (
    generate_session_token,
    hash_password,
    hash_session_token,
    normalize_email,
    perform_dummy_verify,
    verify_password,
)
from app.models.user import User, UserRole
from app.models.user_session import UserSession
from app.services import audit_service

settings = get_settings()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def register_user(
    db: SASession,
    *,
    email: str,
    password: str,
    display_name: str,
) -> User:
    normalized = normalize_email(email)

    existing = db.scalar(select(User).where(User.email == normalized))
    if existing is not None:
        # Generic message: does not confirm which field caused the conflict.
        raise ConflictError(
            "Registration could not be completed with the provided details."
        )

    user = User(
        email=normalized,
        password_hash=hash_password(password),
        display_name=display_name.strip(),
        role=UserRole.USER,
        is_active=True,
    )
    db.add(user)
    db.flush()

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="user.registered",
        resource_type="user",
        resource_id=user.id,
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: SASession, *, email: str, password: str
) -> User | None:
    """Return the user when credentials are valid, otherwise ``None``.

    A dummy verification runs when the account is missing so responses take a
    similar amount of time whether or not the email is registered.
    """
    normalized = normalize_email(email)
    user = db.scalar(select(User).where(User.email == normalized))

    if user is None:
        perform_dummy_verify()
        return None

    if not verify_password(password, user.password_hash):
        return None

    if not user.is_active:
        return None

    return user


def create_session(
    db: SASession,
    *,
    user: User,
    user_agent: str | None = None,
    ip_address: str | None = None,
) -> tuple[str, UserSession]:
    """Create a server-side session and return ``(raw_token, session)``."""
    raw_token = generate_session_token()
    session = UserSession(
        user_id=user.id,
        token_hash=hash_session_token(raw_token),
        expires_at=_utcnow()
        + timedelta(minutes=settings.access_token_expire_minutes),
        user_agent=(user_agent or "")[:255] or None,
        ip_address=(ip_address or "")[:64] or None,
    )
    db.add(session)
    db.flush()

    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="session.created",
        resource_type="session",
        resource_id=session.id,
    )
    db.commit()
    db.refresh(session)
    return raw_token, session


def resolve_session(db: SASession, raw_token: str | None) -> UserSession | None:
    """Return a live session for ``raw_token`` or ``None``."""
    if not raw_token:
        return None

    session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == hash_session_token(raw_token)
        )
    )
    if session is None or session.revoked_at is not None:
        return None
    if session.expires_at <= _utcnow():
        return None
    return session


def touch_session(db: SASession, session: UserSession) -> None:
    session.last_used_at = _utcnow()
    db.commit()


def revoke_session(db: SASession, session: UserSession) -> None:
    if session.revoked_at is None:
        session.revoked_at = _utcnow()

    audit_service.record_event(
        db,
        user_id=session.user_id,
        event_type="session.revoked",
        resource_type="session",
        resource_id=session.id,
    )
    db.commit()
