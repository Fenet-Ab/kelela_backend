"""User self-service route tests."""

from __future__ import annotations

import uuid

from tests.helpers import API, csrf_headers, register_and_login


def _email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def test_get_me_returns_profile(client) -> None:
    email = _email()
    register_and_login(client, email=email, display_name="Selam")
    response = client.get(f"{API}/users/me")
    assert response.status_code == 200
    assert response.json()["email"] == email
    assert response.json()["display_name"] == "Selam"


def test_get_me_requires_authentication(client) -> None:
    assert client.get(f"{API}/users/me").status_code == 401


def test_patch_me_updates_display_name(client) -> None:
    register_and_login(client, email=_email(), display_name="Old Name")
    response = client.patch(
        f"{API}/users/me",
        json={"display_name": "  New Name  "},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    assert response.json()["display_name"] == "New Name"


def test_patch_me_cannot_change_role_or_flags(client) -> None:
    register_and_login(client, email=_email())
    response = client.patch(
        f"{API}/users/me",
        json={"display_name": "Renamed", "role": "admin", "is_active": False},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["display_name"] == "Renamed"
    # Privileged fields are ignored: self-promotion is impossible.
    assert body["role"] == "user"
    assert body["is_active"] is True


def test_patch_me_requires_authentication(client) -> None:
    response = client.patch(f"{API}/users/me", json={"display_name": "Nope"})
    assert response.status_code in (401, 403)


def test_patch_me_rejects_blank_display_name(client) -> None:
    register_and_login(client, email=_email())
    response = client.patch(
        f"{API}/users/me",
        json={"display_name": "   "},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422
