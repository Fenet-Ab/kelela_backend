"""Shared pytest fixtures: isolated PostgreSQL test database and API clients.

Safety
------
Tests never touch ``DATABASE_URL``. They run against ``TEST_DATABASE_URL`` (a
separate ``kelela_test`` database) and refuse to start if the two are identical.
Each test runs inside a transaction that is rolled back afterwards, so runs are
repeatable and no real user data is ever modified or deleted.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Generator, Iterator

# Configure the test environment BEFORE importing application modules so the
# cached Settings instance is built for testing.
os.environ["APP_ENV"] = "testing"
os.environ["RATE_LIMIT_ENABLED"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.engine import Engine, make_url  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app import models  # noqa: E402,F401  (registers models on Base.metadata)
from app.api.deps import reset_rate_limiters  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.base import Base  # noqa: E402

settings = get_settings()


def _maintenance_url(database_url: str) -> str:
    """Return a URL pointing at the default ``postgres`` maintenance database."""
    return (
        make_url(database_url)
        .set(database="postgres")
        .render_as_string(hide_password=False)
    )


@pytest.fixture(scope="session")
def test_engine() -> Generator[Engine, None, None]:
    """Create the isolated test database (if needed) and its schema."""
    test_url = settings.test_database_url
    if not test_url:
        pytest.skip("TEST_DATABASE_URL is not configured.")

    assert test_url != settings.database_url, (
        "Refusing to run tests against the primary (non-test) database."
    )

    db_name = make_url(test_url).database
    admin_engine = create_engine(
        _maintenance_url(test_url), isolation_level="AUTOCOMMIT"
    )
    with admin_engine.connect() as connection:
        exists = connection.execute(
            text("SELECT 1 FROM pg_database WHERE datname = :name"),
            {"name": db_name},
        ).scalar()
        if not exists:
            connection.execute(text(f'CREATE DATABASE "{db_name}"'))
    admin_engine.dispose()

    engine = create_engine(test_url, pool_pre_ping=True, future=True)
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def db_session(test_engine: Engine) -> Generator[Session, None, None]:
    """Provide a session whose work is rolled back at the end of each test."""
    connection = test_engine.connect()
    transaction = connection.begin()
    session = Session(
        bind=connection,
        autoflush=False,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


def _build_client() -> TestClient:
    """Return a TestClient that sends the trusted Origin header by default."""
    return TestClient(app, headers={"Origin": settings.frontend_origin})


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Primary API client sharing the test database session."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    reset_rate_limiters()
    test_client = _build_client()
    try:
        yield test_client
    finally:
        test_client.close()
        app.dependency_overrides.clear()


@pytest.fixture()
def client_factory(
    db_session: Session,
) -> Iterator[Callable[[], TestClient]]:
    """Factory producing additional clients bound to the same test session.

    Used to simulate two independent users (separate cookie jars) within one
    test while sharing a single database transaction.
    """

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    clients: list[TestClient] = []

    def _factory() -> TestClient:
        new_client = _build_client()
        clients.append(new_client)
        return new_client

    try:
        yield _factory
    finally:
        for created in clients:
            created.close()
        app.dependency_overrides.clear()
