"""Case report generation.

The report is an organisational document the user prepares about their own
case. It never invents dates, events, facts, or legal conclusions. An
ActionBridge assessment, when present, is labelled as automated guidance rather
than a finding. Private notes are excluded unless the user explicitly opts in.

Generating a report for preview never persists anything and is never audited.
Exporting a report records a non-sensitive audit event (``report.exported``)
that contains no private content.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy.orm import Session as SASession

from app.models.incident import Incident
from app.models.user import User
from app.schemas.report import (
    CaseReport,
    ReportAssessment,
    ReportEvidenceItem,
    ReportNoteItem,
    ReportTimelineItem,
)
from app.services import (
    audit_service,
    evidence_service,
    incident_service,
    note_service,
    timeline_service,
)

REPORT_DISCLAIMER = (
    "This is a user-prepared organisational document. It is not legal advice, "
    "it is not a court filing, and it does not prove that anything described "
    "here happened. Kelela did not verify any of the information it contains "
    "and cannot guarantee that it would be accepted as evidence."
)

REPORT_LIMITATIONS = [
    "This report was generated from information the account holder entered. "
    "Kelela did not independently verify any of it.",
    "Timeline entries with an unknown date are shown without a date; dates "
    "were never guessed or inferred.",
    "Evidence entries describe records kept separately by the user. Kelela "
    "does not upload, store, or verify the original files.",
    "An optional integrity hash does not prove authenticity, ownership, or "
    "legal admissibility.",
    "Any assessment summary is automated guidance from ActionBridge, not a "
    "decision, a diagnosis, or a verified finding.",
    "Private notes appear only when the account holder explicitly chose to "
    "include them.",
]


def _build_assessment(incident: Incident) -> ReportAssessment | None:
    """Return the saved assessment snapshot, or ``None`` if none was imported."""
    snapshot = (
        incident.assessment_category,
        incident.digital_abuse_severity,
        incident.physical_safety_status,
        incident.coercion_status,
        incident.response_urgency,
        incident.assessment_mode,
    )
    if not any(value is not None for value in snapshot):
        return None
    return ReportAssessment(
        origin="ai_assisted",
        category=incident.assessment_category,
        digital_abuse_severity=incident.digital_abuse_severity,
        physical_safety_status=incident.physical_safety_status,
        coercion_status=incident.coercion_status,
        response_urgency=incident.response_urgency,
        mode=incident.assessment_mode,
    )


def _case_reference(incident: Incident) -> str:
    return f"KC-{str(incident.id)[:8].upper()}"


def build_report(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    include_notes: bool = False,
) -> CaseReport:
    """Assemble a structured report. Nothing is persisted or audited here."""
    incident = incident_service.get_incident(db, user=user, incident_id=incident_id)

    events, _ = timeline_service.list_events(
        db, user=user, incident_id=incident_id
    )
    evidence, _ = evidence_service.list_evidence(
        db, user=user, incident_id=incident_id
    )

    notes: list[ReportNoteItem] = []
    if include_notes:
        owned_notes, _ = note_service.list_notes(
            db, user=user, incident_id=incident_id
        )
        notes = [
            ReportNoteItem(
                id=note.id, content=note.content, created_at=note.created_at
            )
            for note in owned_notes
        ]

    timeline = [
        ReportTimelineItem(
            id=event.id,
            title=event.title,
            description=event.description,
            occurred_at=event.occurred_at,
            occurred_known=event.occurred_at is not None,
            entered_at=event.created_at,
        )
        for event in events
    ]
    evidence_items = [
        ReportEvidenceItem(
            id=record.id,
            title=record.title,
            evidence_type=record.evidence_type,
            description=record.description,
            occurred_at=record.occurred_at,
            original_location=record.original_location,
            sha256_hash=record.sha256_hash,
        )
        for record in evidence
    ]

    return CaseReport(
        case_reference=_case_reference(incident),
        generated_at=datetime.now(timezone.utc),
        title=incident.title,
        category=incident.category,
        status=incident.status,
        priority=incident.priority,
        incident_date=incident.incident_date,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        assessment=_build_assessment(incident),
        description=incident.description,
        timeline=timeline,
        evidence=evidence_items,
        notes=notes,
        notes_included=include_notes,
        disclaimer=REPORT_DISCLAIMER,
        limitations=list(REPORT_LIMITATIONS),
    )


def export_report(
    db: SASession,
    *,
    user: User,
    incident_id: uuid.UUID,
    include_notes: bool = False,
) -> CaseReport:
    """Build a report for export and record a non-sensitive audit event."""
    report = build_report(
        db, user=user, incident_id=incident_id, include_notes=include_notes
    )
    audit_service.record_event(
        db,
        user_id=user.id,
        event_type="report.exported",
        resource_type="incident",
        resource_id=incident_id,
    )
    db.commit()
    return report
