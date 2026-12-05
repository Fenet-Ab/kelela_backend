"""Small request helpers shared across API tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
from httpx import Response

from app.core.config import get_settings

settings = get_settings()

API = settings.api_v1_prefix
DEFAULT_PASSWORD = "KelelaTest123"


def register(
    client: TestClient,
    *,
    email: str,
    password: str = DEFAULT_PASSWORD,
    display_name: str = "Test User",
) -> Response:
    """POST /auth/register and return the raw response."""
    return client.post(
        f"{API}/auth/register",
        json={
            "email": email,
            "password": password,
            "display_name": display_name,
        },
    )


def login(
    client: TestClient,
    *,
    email: str,
    password: str = DEFAULT_PASSWORD,
) -> Response:
    """POST /auth/login and return the raw response."""
    return client.post(
        f"{API}/auth/login",
        json={"email": email, "password": password},
    )


def csrf_headers(client: TestClient) -> dict[str, str]:
    """Return the double-submit CSRF header for state-changing requests."""
    token = client.cookies.get(settings.csrf_cookie_name)
    return {"X-CSRF-Token": token} if token else {}


def register_and_login(
    client: TestClient,
    *,
    email: str,
    password: str = DEFAULT_PASSWORD,
    display_name: str = "Test User",
) -> dict[str, object]:
    """Register then log in on ``client``; assert both steps succeed."""
    registration = register(
        client, email=email, password=password, display_name=display_name
    )
    assert registration.status_code == 201, registration.text
    session = login(client, email=email, password=password)
    assert session.status_code == 200, session.text
    return session.json()
