"""phase 4 survivor-controlled case management

Adds the case-management structures on top of the Phase 2 schema:

- a new ``incident_events`` timeline table
- incident date + optional ActionBridge snapshot columns on ``incidents``
- the ``archived`` value on the ``incident_status`` enum
- ``updated_at`` on ``incident_notes`` (notes can now be edited)
- ``evidence_records`` restructured from upload metadata into a metadata-only
  evidence register (no filename/content-type/size columns), with a new
  ``evidence_type`` enum and an optional timeline link

Revision ID: 8f3a1c2b7d10
Revises: 41d1aac63638
Create Date: 2026-12-05 14:30:00.000000

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


# revision identifiers, used by Alembic.
revision: str = "8f3a1c2b7d10"
down_revision: Union[str, None] = "41d1aac63638"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()

    # --- incident_status: add the 'archived' value ------------------------- #
    op.execute("ALTER TYPE incident_status ADD VALUE IF NOT EXISTS 'archived'")

    # --- incidents: incident date + optional assessment snapshot ----------- #
    op.add_column(
        "incidents",
        sa.Column("incident_date", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "incidents", sa.Column("assessment_category", sa.String(64), nullable=True)
    )
    op.add_column(
        "incidents",
        sa.Column("digital_abuse_severity", sa.String(32), nullable=True),
    )
    op.add_column(
        "incidents",
        sa.Column("physical_safety_status", sa.String(32), nullable=True),
    )
    op.add_column(
        "incidents", sa.Column("coercion_status", sa.String(32), nullable=True)
    )
    op.add_column(
        "incidents", sa.Column("response_urgency", sa.String(16), nullable=True)
    )
    op.add_column(
        "incidents", sa.Column("assessment_mode", sa.String(16), nullable=True)
    )

    # --- incident_notes: editable notes need an updated_at ----------------- #
    op.add_column(
        "incident_notes",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )

    # --- incident_events: chronology that is separate from the entry date -- #
    op.create_table(
        "incident_events",
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name=op.f("fk_incident_events_incident_id_incidents"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_incident_events_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_events")),
    )
    op.create_index(
        op.f("ix_incident_events_incident_id"),
        "incident_events",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_events_user_id"),
        "incident_events",
        ["user_id"],
        unique=False,
    )

    # --- evidence_records: restructure into a metadata-only register ------- #
    # The old table described uploaded files; Phase 4 keeps metadata only.
    op.drop_column("evidence_records", "filename")
    op.drop_column("evidence_records", "content_type")
    op.drop_column("evidence_records", "file_size")
    op.drop_column("evidence_records", "integrity_hash")
    op.drop_column("evidence_records", "verification_status")
    # Replace the old three-value verification enum with the single state that
    # remains meaningful: nothing here has been verified by Kelela.
    postgresql.ENUM(
        "unverified", "verified", "failed", name="verification_status"
    ).drop(bind, checkfirst=True)

    evidence_type = postgresql.ENUM(
        "screenshot",
        "message_export",
        "audio",
        "document",
        "link",
        "note",
        "other",
        name="evidence_type",
    )
    evidence_type.create(bind, checkfirst=True)
    verification_status = postgresql.ENUM(
        "unverified", name="verification_status"
    )
    verification_status.create(bind, checkfirst=True)

    op.add_column(
        "evidence_records",
        sa.Column("title", sa.String(200), nullable=False, server_default=""),
    )
    op.alter_column("evidence_records", "title", server_default=None)
    op.add_column(
        "evidence_records",
        sa.Column(
            "evidence_type",
            postgresql.ENUM(
                "screenshot",
                "message_export",
                "audio",
                "document",
                "link",
                "note",
                "other",
                name="evidence_type",
                create_type=False,
            ),
            nullable=False,
            server_default="other",
        ),
    )
    op.alter_column("evidence_records", "evidence_type", server_default=None)
    op.add_column(
        "evidence_records",
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
    )
    op.alter_column("evidence_records", "description", server_default=None)
    op.add_column(
        "evidence_records",
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "evidence_records", sa.Column("timeline_event_id", sa.Uuid(), nullable=True)
    )
    op.add_column(
        "evidence_records",
        sa.Column("original_location", sa.String(255), nullable=True),
    )
    op.add_column(
        "evidence_records", sa.Column("sha256_hash", sa.String(64), nullable=True)
    )
    op.add_column(
        "evidence_records",
        sa.Column(
            "verification_status",
            postgresql.ENUM(
                "unverified",
                name="verification_status",
                create_type=False,
            ),
            nullable=False,
            server_default="unverified",
        ),
    )
    op.alter_column("evidence_records", "verification_status", server_default=None)
    op.add_column(
        "evidence_records",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_foreign_key(
        op.f("fk_evidence_records_timeline_event_id_incident_events"),
        "evidence_records",
        "incident_events",
        ["timeline_event_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        op.f("ix_evidence_records_timeline_event_id"),
        "evidence_records",
        ["timeline_event_id"],
        unique=False,
    )


def downgrade() -> None:
    bind = op.get_bind()

    op.drop_index(
        op.f("ix_evidence_records_timeline_event_id"),
        table_name="evidence_records",
    )
    op.drop_constraint(
        op.f("fk_evidence_records_timeline_event_id_incident_events"),
        "evidence_records",
        type_="foreignkey",
    )
    op.drop_column("evidence_records", "updated_at")
    op.drop_column("evidence_records", "verification_status")
    op.drop_column("evidence_records", "sha256_hash")
    op.drop_column("evidence_records", "original_location")
    op.drop_column("evidence_records", "timeline_event_id")
    op.drop_column("evidence_records", "occurred_at")
    op.drop_column("evidence_records", "description")
    op.drop_column("evidence_records", "evidence_type")
    op.drop_column("evidence_records", "title")

    postgresql.ENUM("unverified", name="verification_status").drop(
        bind, checkfirst=True
    )
    postgresql.ENUM(
        "screenshot",
        "message_export",
        "audio",
        "document",
        "link",
        "note",
        "other",
        name="evidence_type",
    ).drop(bind, checkfirst=True)

    postgresql.ENUM(
        "unverified", "verified", "failed", name="verification_status"
    ).create(bind, checkfirst=True)
    op.add_column(
        "evidence_records",
        sa.Column(
            "filename", sa.String(255), nullable=False, server_default=""
        ),
    )
    op.add_column(
        "evidence_records",
        sa.Column(
            "content_type", sa.String(127), nullable=False, server_default=""
        ),
    )
    op.add_column(
        "evidence_records",
        sa.Column("file_size", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.add_column(
        "evidence_records",
        sa.Column("integrity_hash", sa.String(128), nullable=True),
    )
    op.add_column(
        "evidence_records",
        sa.Column(
            "verification_status",
            postgresql.ENUM(
                "unverified",
                "verified",
                "failed",
                name="verification_status",
                create_type=False,
            ),
            nullable=False,
            server_default="unverified",
        ),
    )

    op.drop_index(
        op.f("ix_incident_events_user_id"), table_name="incident_events"
    )
    op.drop_index(
        op.f("ix_incident_events_incident_id"), table_name="incident_events"
    )
    op.drop_table("incident_events")

    op.drop_column("incident_notes", "updated_at")

    op.drop_column("incidents", "assessment_mode")
    op.drop_column("incidents", "response_urgency")
    op.drop_column("incidents", "coercion_status")
    op.drop_column("incidents", "physical_safety_status")
    op.drop_column("incidents", "digital_abuse_severity")
    op.drop_column("incidents", "assessment_category")
    op.drop_column("incidents", "incident_date")

    # PostgreSQL cannot remove a value from an enum type, so 'archived' is left
    # in place on downgrade. This is a documented, one-way change.
