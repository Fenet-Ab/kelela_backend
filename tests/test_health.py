"""Health, database connectivity, and schema tests."""

from __future__ import annotations

from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from tests.helpers import API


def test_health_reports_ok(client) -> None:
    response = client.get(f"{API}/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["app"] == "Kelela"
    assert body["environment"] == "testing"
    assert body["version"]


def test_health_exposes_no_infrastructure_details(client) -> None:
    body = client.get(f"{API}/health").json()
    serialized = str(body).lower()
    for leaked in (
        "password",
        "secret",
        "postgresql",
        "5436",
        "localhost",
        "127.0.0.1",
    ):
        assert leaked not in serialized


def test_database_connectivity(db_session: Session) -> None:
    assert db_session.execute(text("SELECT 1")).scalar() == 1


def test_expected_tables_exist(db_session: Session) -> None:
    inspector = inspect(db_session.get_bind())
    tables = set(inspector.get_table_names())
    assert {
        "users",
        "sessions",
        "incidents",
        "incident_notes",
        "evidence_records",
        "audit_events",
    } <= tables
