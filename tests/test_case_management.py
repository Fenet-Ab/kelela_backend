"""Phase 4: survivor-controlled case management tests.

Covers case creation (including from an ActionBridge assessment), ownership
isolation across every sub-resource, the timeline, private notes, the
metadata-only evidence register, report generation and export, and the privacy
guarantees around audit events and file uploads.
"""

from __future__ import annotations

import uuid

from httpx import Response
from sqlalchemy import select

from app.models.audit_event import AuditEvent
from app.models.evidence_record import EvidenceRecord
from app.models.incident_event import IncidentEvent
from app.models.incident_note import IncidentNote
from tests.helpers import API, csrf_headers, register_and_login

VALID_HASH = "a" * 64


def _email() -> str:
    return f"case-{uuid.uuid4().hex[:12]}@example.com"


def _create_case(client, **overrides: object) -> Response:
    payload: dict[str, object] = {
        "title": "Case title",
        "description": "What happened, in the user's own words.",
        "category": "harassment",
    }
    payload.update(overrides)
    return client.post(
        f"{API}/incidents", json=payload, headers=csrf_headers(client)
    )


def _case_id(client, **overrides: object) -> str:
    response = _create_case(client, **overrides)
    assert response.status_code == 201, response.text
    return response.json()["id"]


# --------------------------------------------------------------------------- #
# Case creation from an assessment, and status support
# --------------------------------------------------------------------------- #
def test_case_from_assessment_stores_snapshot(client) -> None:
    register_and_login(client, email=_email())
    response = _create_case(
        client,
        category="coercion",
        incident_date="2026-01-01T10:00:00Z",
        assessment_category="sextortion_or_coercion",
        digital_abuse_severity="high",
        physical_safety_status="no_indication",
        coercion_status="active_coercion",
        response_urgency="prompt",
        assessment_mode="full",
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["assessment_category"] == "sextortion_or_coercion"
    assert body["digital_abuse_severity"] == "high"
    assert body["physical_safety_status"] == "no_indication"
    assert body["coercion_status"] == "active_coercion"
    assert body["response_urgency"] == "prompt"
    assert body["assessment_mode"] == "full"
    assert body["incident_date"].startswith("2026-01-01")


def test_manual_case_without_assessment(client) -> None:
    register_and_login(client, email=_email())
    body = _create_case(client, title="Manual case").json()
    assert body["assessment_category"] is None
    assert body["assessment_mode"] is None
    assert body["incident_date"] is None


def test_case_can_be_archived(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.patch(
        f"{API}/incidents/{case_id}",
        json={"status": "archived"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    assert response.json()["status"] == "archived"

    listed = client.get(f"{API}/incidents", params={"status": "archived"})
    assert listed.status_code == 200
    assert listed.json()["total"] == 1


def test_list_cases_filter_by_category(client) -> None:
    register_and_login(client, email=_email())
    _create_case(client, title="Coercion case", category="coercion")
    _create_case(client, title="Doxxing case", category="doxxing")

    response = client.get(f"{API}/incidents", params={"category": "coercion"})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["title"] == "Coercion case"


# --------------------------------------------------------------------------- #
# Timeline
# --------------------------------------------------------------------------- #
def test_timeline_requires_authentication(client) -> None:
    assert client.get(f"{API}/incidents/{uuid.uuid4()}/timeline").status_code == 401


def test_timeline_is_chronological_and_unknown_dates_last(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/timeline"

    assert (
        client.post(
            url,
            json={"title": "Second", "occurred_at": "2026-02-01T09:00:00Z"},
            headers=csrf_headers(client),
        ).status_code
        == 201
    )
    assert (
        client.post(
            url, json={"title": "Unknown"}, headers=csrf_headers(client)
        ).status_code
        == 201
    )
    assert (
        client.post(
            url,
            json={"title": "First", "occurred_at": "2026-01-01T09:00:00Z"},
            headers=csrf_headers(client),
        ).status_code
        == 201
    )

    response = client.get(url)
    assert response.status_code == 200
    items = response.json()["items"]
    assert [item["title"] for item in items] == ["First", "Second", "Unknown"]
    assert items[2]["occurred_at"] is None


def test_timeline_edit_and_delete(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/timeline"
    created = client.post(
        url, json={"title": "Original"}, headers=csrf_headers(client)
    ).json()

    updated = client.patch(
        f"{url}/{created['id']}",
        json={"title": "Corrected", "occurred_at": "2026-03-01T00:00:00Z"},
        headers=csrf_headers(client),
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["title"] == "Corrected"
    assert body["occurred_at"].startswith("2026-03-01")

    deleted = client.delete(
        f"{url}/{created['id']}", headers=csrf_headers(client)
    )
    assert deleted.status_code == 204
    assert client.get(url).json()["total"] == 0


def test_timeline_rejects_empty_title(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.post(
        f"{API}/incidents/{case_id}/timeline",
        json={"title": "   "},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422


def test_timeline_cross_user_isolation(client, client_factory) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/timeline"
    created = client.post(
        url, json={"title": "Private event"}, headers=csrf_headers(client)
    ).json()

    other = client_factory()
    register_and_login(other, email=_email())

    assert other.get(url).status_code == 404
    assert (
        other.post(
            url, json={"title": "Injected"}, headers=csrf_headers(other)
        ).status_code
        == 404
    )
    assert (
        other.patch(
            f"{url}/{created['id']}",
            json={"title": "Hijacked"},
            headers=csrf_headers(other),
        ).status_code
        == 404
    )
    assert (
        other.delete(
            f"{url}/{created['id']}", headers=csrf_headers(other)
        ).status_code
        == 404
    )


# --------------------------------------------------------------------------- #
# Private notes
# --------------------------------------------------------------------------- #
def test_notes_crud(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/notes"

    assert client.get(url).json()["total"] == 0

    created = client.post(
        url, json={"content": "Something I want to remember."},
        headers=csrf_headers(client),
    )
    assert created.status_code == 201
    note_id = created.json()["id"]

    listed = client.get(url)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1

    updated = client.patch(
        f"{url}/{note_id}",
        json={"content": "Something I want to remember, corrected."},
        headers=csrf_headers(client),
    )
    assert updated.status_code == 200
    assert updated.json()["content"].endswith("corrected.")

    deleted = client.delete(f"{url}/{note_id}", headers=csrf_headers(client))
    assert deleted.status_code == 204
    assert client.get(url).json()["total"] == 0


def test_note_rejects_empty_content(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.post(
        f"{API}/incidents/{case_id}/notes",
        json={"content": "   "},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422


def test_notes_cross_user_isolation(client, client_factory) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/notes"
    note_id = client.post(
        url, json={"content": "Private"}, headers=csrf_headers(client)
    ).json()["id"]

    other = client_factory()
    register_and_login(other, email=_email())

    assert other.get(url).status_code == 404
    assert (
        other.delete(
            f"{url}/{note_id}", headers=csrf_headers(other)
        ).status_code
        == 404
    )


# --------------------------------------------------------------------------- #
# Evidence register (metadata only)
# --------------------------------------------------------------------------- #
def test_evidence_metadata_crud(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/evidence"

    assert client.get(url).json()["total"] == 0

    created = client.post(
        url,
        json={
            "title": "Screenshot of messages",
            "evidence_type": "screenshot",
            "description": "Conversation from the same evening.",
            "occurred_at": "2026-01-02T20:00:00Z",
            "original_location": "Personal phone, locked folder",
            "sha256_hash": VALID_HASH.upper(),
        },
        headers=csrf_headers(client),
    )
    assert created.status_code == 201, created.text
    body = created.json()
    # Hashes are normalised to lowercase and never represent an uploaded file.
    assert body["sha256_hash"] == VALID_HASH
    assert body["original_location"] == "Personal phone, locked folder"
    assert "filename" not in body and "file_size" not in body

    evidence_id = body["id"]
    updated = client.patch(
        f"{url}/{evidence_id}",
        json={"title": "Screenshot of the messages"},
        headers=csrf_headers(client),
    )
    assert updated.status_code == 200
    assert updated.json()["title"] == "Screenshot of the messages"

    deleted = client.delete(
        f"{url}/{evidence_id}", headers=csrf_headers(client)
    )
    assert deleted.status_code == 204
    assert client.get(url).json()["total"] == 0


def test_evidence_rejects_invalid_hash(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.post(
        f"{API}/incidents/{case_id}/evidence",
        json={"title": "Bad hash", "sha256_hash": "not-a-hash"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_evidence_requires_title(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.post(
        f"{API}/incidents/{case_id}/evidence",
        json={"evidence_type": "document"},
        headers=csrf_headers(client),
    )
    assert response.status_code == 422


def test_evidence_timeline_link_must_belong_to_same_case(client) -> None:
    register_and_login(client, email=_email())
    first_case = _case_id(client, title="First")
    second_case = _case_id(client, title="Second")

    event_id = client.post(
        f"{API}/incidents/{first_case}/timeline",
        json={"title": "Event in the first case"},
        headers=csrf_headers(client),
    ).json()["id"]

    # Linking to an event from a different case is rejected.
    bad = client.post(
        f"{API}/incidents/{second_case}/evidence",
        json={"title": "Evidence", "timeline_event_id": event_id},
        headers=csrf_headers(client),
    )
    assert bad.status_code == 422

    # The same link is accepted inside the owning case.
    good = client.post(
        f"{API}/incidents/{first_case}/evidence",
        json={"title": "Evidence", "timeline_event_id": event_id},
        headers=csrf_headers(client),
    )
    assert good.status_code == 201, good.text
    assert good.json()["timeline_event_id"] == event_id


def test_evidence_cross_user_isolation(client, client_factory) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    url = f"{API}/incidents/{case_id}/evidence"
    evidence_id = client.post(
        url, json={"title": "Private record"}, headers=csrf_headers(client)
    ).json()["id"]

    other = client_factory()
    register_and_login(other, email=_email())

    assert other.get(url).status_code == 404
    assert (
        other.delete(
            f"{url}/{evidence_id}", headers=csrf_headers(other)
        ).status_code
        == 404
    )


def test_no_evidence_upload_endpoint_exists(client) -> None:
    """There must be no file-upload capability anywhere in the API."""
    schema = client.get("/openapi.json").json()
    paths = list(schema["paths"].keys())
    assert not any("upload" in path for path in paths)
    # A guessed upload URL is not routable.
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    response = client.post(
        f"{API}/incidents/{case_id}/evidence/upload",
        json={},
        headers=csrf_headers(client),
    )
    assert response.status_code in (404, 405)


# --------------------------------------------------------------------------- #
# Case report
# --------------------------------------------------------------------------- #
def _seed_case_with_content(client) -> str:
    case_id = _case_id(
        client,
        title="Reported case",
        description="A description the user wrote.",
        category="coercion",
        incident_date="2026-01-01T10:00:00Z",
        assessment_category="sextortion_or_coercion",
        digital_abuse_severity="high",
        physical_safety_status="no_indication",
        coercion_status="active_coercion",
        response_urgency="prompt",
        assessment_mode="full",
    )
    client.post(
        f"{API}/incidents/{case_id}/timeline",
        json={"title": "Known date", "occurred_at": "2026-01-05T10:00:00Z"},
        headers=csrf_headers(client),
    )
    client.post(
        f"{API}/incidents/{case_id}/timeline",
        json={"title": "Date not remembered"},
        headers=csrf_headers(client),
    )
    client.post(
        f"{API}/incidents/{case_id}/evidence",
        json={"title": "Message export", "evidence_type": "message_export"},
        headers=csrf_headers(client),
    )
    client.post(
        f"{API}/incidents/{case_id}/notes",
        json={"content": "A very private thought."},
        headers=csrf_headers(client),
    )
    return case_id


def test_report_generation_has_expected_sections(client) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    response = client.post(
        f"{API}/incidents/{case_id}/report", json={}
    )
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["case_reference"].startswith("KC-")
    assert body["title"] == "Reported case"
    assert body["description"] == "A description the user wrote."
    assert len(body["timeline"]) == 2
    assert len(body["evidence"]) == 1
    assert body["assessment"]["origin"] == "ai_assisted"
    assert body["assessment"]["category"] == "sextortion_or_coercion"
    assert body["disclaimer"]
    assert body["limitations"]


def test_report_marks_unknown_dates_without_inventing_them(client) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    timeline = client.post(
        f"{API}/incidents/{case_id}/report", json={}
    ).json()["timeline"]
    unknown = next(item for item in timeline if item["title"] == "Date not remembered")
    known = next(item for item in timeline if item["title"] == "Known date")
    assert unknown["occurred_known"] is False
    assert unknown["occurred_at"] is None
    assert known["occurred_known"] is True
    # The entry date is always recorded and is distinct from the event date.
    assert unknown["entered_at"]


def test_report_excludes_notes_by_default(client) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    body = client.post(f"{API}/incidents/{case_id}/report", json={}).json()
    assert body["notes_included"] is False
    assert body["notes"] == []


def test_report_includes_notes_only_when_selected(client) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    # Preview with the explicit opt-in.
    selected = client.post(
        f"{API}/incidents/{case_id}/report", json={"include_notes": True}
    ).json()
    assert selected["notes_included"] is True
    assert len(selected["notes"]) == 1
    assert selected["notes"][0]["content"] == "A very private thought."


def test_report_without_assessment_has_no_assessment_block(client) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client, title="Manual only")
    body = client.post(f"{API}/incidents/{case_id}/report", json={}).json()
    assert body["assessment"] is None


def test_report_cross_user_isolation(client, client_factory) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)

    other = client_factory()
    register_and_login(other, email=_email())
    assert (
        other.post(f"{API}/incidents/{case_id}/report", json={}).status_code
        == 404
    )


def test_report_export_records_audit_without_content(client, db_session) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    response = client.post(
        f"{API}/incidents/{case_id}/report/export",
        json={"include_notes": True},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200

    events = list(
        db_session.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "report.exported")
        )
    )
    assert len(events) == 1
    event = events[0]
    assert event.resource_type == "incident"
    assert event.resource_id == case_id
    # No private content is stored on the audit record.
    blob = " ".join(
        str(value)
        for value in (event.event_type, event.resource_type, event.resource_id)
    )
    assert "very private thought" not in blob
    assert "description the user wrote" not in blob


def test_audit_events_never_contain_private_content(client, db_session) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)
    client.post(
        f"{API}/incidents/{case_id}/report/export",
        json={"include_notes": True},
        headers=csrf_headers(client),
    )

    events = list(db_session.scalars(select(AuditEvent)))
    assert any(event.event_type == "incident.created" for event in events)
    assert any(event.event_type == "report.exported" for event in events)

    rendered = " ".join(
        f"{event.event_type} {event.resource_type} {event.resource_id}"
        for event in events
    )
    for secret in (
        "A description the user wrote",
        "A very private thought.",
        "Message export",
        "Known date",
    ):
        assert secret not in rendered


# --------------------------------------------------------------------------- #
# Deletion of related records
# --------------------------------------------------------------------------- #
def test_deleting_case_removes_related_records(client, db_session) -> None:
    register_and_login(client, email=_email())
    case_id = _seed_case_with_content(client)

    assert db_session.scalars(select(IncidentEvent)).all()
    assert db_session.scalars(select(IncidentNote)).all()
    assert db_session.scalars(select(EvidenceRecord)).all()

    deleted = client.delete(
        f"{API}/incidents/{case_id}", headers=csrf_headers(client)
    )
    assert deleted.status_code == 204

    # Cascading delete removes the timeline, notes, and evidence register.
    assert db_session.scalars(select(IncidentEvent)).all() == []
    assert db_session.scalars(select(IncidentNote)).all() == []
    assert db_session.scalars(select(EvidenceRecord)).all() == []


def test_deleting_timeline_event_clears_evidence_link(client, db_session) -> None:
    register_and_login(client, email=_email())
    case_id = _case_id(client)
    event_id = client.post(
        f"{API}/incidents/{case_id}/timeline",
        json={"title": "Linked event"},
        headers=csrf_headers(client),
    ).json()["id"]
    evidence_id = client.post(
        f"{API}/incidents/{case_id}/evidence",
        json={"title": "Linked evidence", "timeline_event_id": event_id},
        headers=csrf_headers(client),
    ).json()["id"]

    assert (
        client.delete(
            f"{API}/incidents/{case_id}/timeline/{event_id}",
            headers=csrf_headers(client),
        ).status_code
        == 204
    )

    db_session.expire_all()
    record = db_session.get(EvidenceRecord, uuid.UUID(evidence_id))
    assert record is not None
    assert record.timeline_event_id is None
