"""Database initialization helpers.

Production schema management uses Alembic migrations (see ``backend/alembic``).
``create_all`` exists only as a convenience for local experiments and the test
suite; it is intentionally not called at application startup.
"""

from __future__ import annotations

import logging

from app.db.session import engine
from app.models.base import Base

logger = logging.getLogger("kelela.db")


def import_models() -> None:
    """Import every model module so ``Base.metadata`` is fully populated."""
    # Imported for side effects (model registration).
    from app import models  # noqa: F401


def create_all() -> None:
    """Create all tables directly. Development and tests only."""
    import_models()
    logger.warning(
        "create_all() is for development/tests only. Use Alembic migrations "
        "as the production schema-management strategy."
    )
    Base.metadata.create_all(bind=engine)


def drop_all() -> None:
    """Drop all tables. Development and tests only."""
    import_models()
    Base.metadata.drop_all(bind=engine)
