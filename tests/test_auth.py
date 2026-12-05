"""Authentication and session tests."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.user import User

from tests.helpers import (
    API,
    DEFAULT_PASSWORD,
    csrf_headers,
    login,
    register,
    register_and_login,
)

settings = get_settings()


def _email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
def test_register_creates_user_with_hashed_password(
    client, db_session: Session
) -> None:
    email = _email()
    response = register(client, email=email, display_name="Amina")
    assert response.status_code == 201, response.text

    body = response.json()
    assert body["email"] == email
    assert body["display_name"] == "Amina"
    assert body["role"] == "user"
    assert body["is_active"] is True
    # Password material is never returned.
    assert "password_hash" not in body
    assert "password" not in body

    stored = db_session.scalar(select(User).where(User.email == email))
    assert stored is not None
    assert stored.password_hash != DEFAULT_PASSWORD
    assert stored.password_hash.startswith("$argon2id$")


def test_register_normalizes_email(client) -> None:
    email = _email()
    response = register(client, email=email.upper())
    assert response.status_code == 201
    assert response.json()["email"] == email.lower()


def test_register_rejects_duplicate_email(client) -> None:
    email = _email()
    assert register(client, email=email).status_code == 201

    duplicate = register(client, email=email)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "conflict"


def test_register_duplicate_is_case_insensitive(client) -> None:
    email = _email()
    assert register(client, email=email).status_code == 201
    assert register(client, email=email.upper()).status_code == 409


def test_register_rejects_weak_password(client) -> None:
    response = register(client, email=_email(), password="passwordonly")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_register_rejects_invalid_email(client) -> None:
    response = register(client, email="not-an-email")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_register_rejects_blank_display_name(client) -> None:
    response = register(client, email=_email(), display_name="   ")
    assert response.status_code == 422


# --------------------------------------------------------------------------- #
# Login
# --------------------------------------------------------------------------- #
def test_login_with_valid_credentials_sets_http_only_cookie(client) -> None:
    email = _email()
    register(client, email=email)
    response = login(client, email=email)
    assert response.status_code == 200

    assert client.cookies.get(settings.session_cookie_name)
    set_cookie = "\n".join(response.headers.get_list("set-cookie")).lower()
    assert settings.session_cookie_name in set_cookie
    assert "httponly" in set_cookie

    body = response.json()
    assert body["email"] == email
    assert "password_hash" not in body


def test_login_is_case_insensitive_for_email(client) -> None:
    email = _email()
    register(client, email=email)
    assert login(client, email=email.upper()).status_code == 200


def test_login_with_wrong_password_is_generic(client) -> None:
    email = _email()
    register(client, email=email)
    response = login(client, email=email, password="WrongPassword123")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


def test_login_does_not_reveal_registered_email(client) -> None:
    known = _email()
    register(client, email=known)

    wrong_password = login(client, email=known, password="WrongPassword123")
    unknown_email = login(client, email=_email(), password="WrongPassword123")

    # Identical status and message: no account enumeration signal.
    assert wrong_password.status_code == unknown_email.status_code == 401
    assert (
        wrong_password.json()["error"]["message"]
        == unknown_email.json()["error"]["message"]
    )


# --------------------------------------------------------------------------- #
# Current user
# --------------------------------------------------------------------------- #
def test_me_requires_authentication(client) -> None:
    response = client.get(f"{API}/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


def test_me_returns_authenticated_user(client) -> None:
    email = _email()
    register_and_login(client, email=email, display_name="Hiwot")
    response = client.get(f"{API}/auth/me")
    assert response.status_code == 200
    assert response.json()["email"] == email
    assert response.json()["display_name"] == "Hiwot"


# --------------------------------------------------------------------------- #
# Logout
# --------------------------------------------------------------------------- #
def test_logout_requires_csrf_token(client) -> None:
    register_and_login(client, email=_email())
    response = client.post(f"{API}/auth/logout")
    assert response.status_code == 403


def test_logout_revokes_session_server_side(client, client_factory) -> None:
    email = _email()
    register_and_login(client, email=email)
    raw_session = client.cookies.get(settings.session_cookie_name)
    assert raw_session

    logout = client.post(f"{API}/auth/logout", headers=csrf_headers(client))
    assert logout.status_code == 204

    # A separate client replays the old cookie: the revoked session is rejected.
    replay_client = client_factory()
    replay_client.cookies.set(
        settings.session_cookie_name, raw_session, domain="testserver", path="/"
    )
    assert replay_client.get(f"{API}/auth/me").status_code == 401
