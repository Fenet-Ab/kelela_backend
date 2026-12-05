"""Incident management and ownership-isolation tests."""

from __future__ import annotations

import uuid

from httpx import Response

from tests.helpers import API, csrf_headers, register_and_login


def _email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


def _create_incident(client, **overrides: str) -> Response:
    payload = {
        "title": "Harassing messages",
        "description": "Repeated unwanted messages on a social platform.",
        "category": "harassment",
        "priority": "elevated",
    }
    payload.update(overrides)
    return client.post(
        f"{API}/incidents", json=payload, headers=csrf_headers(client)
    )


# --------------------------------------------------------------------------- #
# Creation
# --------------------------------------------------------------------------- #
def test_create_incident(client) -> None:
    register_and_login(client, email=_email())
    response = _create_incident(client)
    assert response.status_code == 201, response.text

    body = response.json()
    assert body["title"] == "Harassing messages"
    assert body["category"] == "harassment"
    assert body["status"] == "new"
    assert body["priority"] == "elevated"
    assert body["user_id"]
    assert body["id"]


def test_create_incident_requires_authentication(client) -> None:
    response = client.post(
        f"{API}/incidents",
        json={"title": "Anonymous"},
        headers=csrf_headers(client),
    )
    assert response.status_code in (401, 403)


def test_create_incident_rejects_invalid_category(client) -> None:
    register_and_login(client, email=_email())
    response = _create_incident(client, category="not-a-real-category")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_create_incident_requires_title(client) -> None:
    register_and_login(client, email=_email())
    response = client.post(
        f"{API}/incidents",
        json={"description": "no title here"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422


# --------------------------------------------------------------------------- #
# Listing
# --------------------------------------------------------------------------- #
def test_list_incidents_returns_only_owned(client, client_factory) -> None:
    register_and_login(client, email=_email())
    assert _create_incident(client, title="Mine").status_code == 201

    other = client_factory()
    register_and_login(other, email=_email())
    assert _create_incident(other, title="Theirs").status_code == 201

    response = client.get(f"{API}/incidents")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert [item["title"] for item in body["items"]] == ["Mine"]


def test_list_incidents_can_filter_by_status(client) -> None:
    register_and_login(client, email=_email())
    first = _create_incident(client, title="One").json()
    _create_incident(client, title="Two")
    client.patch(
        f"{API}/incidents/{first['id']}",
        json={"status": "resolved"},
        headers=csrf_headers(client),
    )

    response = client.get(f"{API}/incidents", params={"status": "resolved"})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["title"] == "One"


def test_list_incidents_requires_authentication(client) -> None:
    assert client.get(f"{API}/incidents").status_code == 401


# --------------------------------------------------------------------------- #
# Retrieval / update / delete
# --------------------------------------------------------------------------- #
def test_get_incident(client) -> None:
    register_and_login(client, email=_email())
    created = _create_incident(client).json()
    response = client.get(f"{API}/incidents/{created['id']}")
    assert response.status_code == 200
    assert response.json()["id"] == created["id"]


def test_get_unknown_incident_returns_404(client) -> None:
    register_and_login(client, email=_email())
    response = client.get(f"{API}/incidents/{uuid.uuid4()}")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


def test_update_incident(client) -> None:
    register_and_login(client, email=_email())
    created = _create_incident(client).json()
    response = client.patch(
        f"{API}/incidents/{created['id']}",
        json={"status": "in_progress", "priority": "low"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "in_progress"
    assert body["priority"] == "low"
    # Ownership never changes.
    assert body["user_id"] == created["user_id"]


def test_update_incident_rejects_invalid_status(client) -> None:
    register_and_login(client, email=_email())
    created = _create_incident(client).json()
    response = client.patch(
        f"{API}/incidents/{created['id']}",
        json={"status": "banana"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422


def test_delete_incident(client) -> None:
    register_and_login(client, email=_email())
    created = _create_incident(client).json()

    deleted = client.delete(
        f"{API}/incidents/{created['id']}", headers=csrf_headers(client)
    )
    assert deleted.status_code == 204
    assert deleted.content == b""

    assert client.get(f"{API}/incidents/{created['id']}").status_code == 404


# --------------------------------------------------------------------------- #
# Ownership isolation
# --------------------------------------------------------------------------- #
def test_other_users_cannot_access_incident(client, client_factory) -> None:
    register_and_login(client, email=_email())
    created = _create_incident(client, title="Private").json()

    other = client_factory()
    register_and_login(other, email=_email())

    # 404 rather than 403: existence of another user's resource is not disclosed.
    assert other.get(f"{API}/incidents/{created['id']}").status_code == 404
    assert (
        other.patch(
            f"{API}/incidents/{created['id']}",
            json={"title": "Hijacked"},
            headers=csrf_headers(other),
        ).status_code
        == 404
    )
    assert (
        other.delete(
            f"{API}/incidents/{created['id']}", headers=csrf_headers(other)
        ).status_code
        == 404
    )
