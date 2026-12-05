"""Self-contained "hackathon MVP" API: protected image hashes and incident
records.

This module is deliberately independent of the PostgreSQL/SQLAlchemy stack so
it can run with zero extra infrastructure and survive a backend restart. It
uses only the Python standard library (``sqlite3``) plus FastAPI/Pydantic.

Privacy model
-------------
* Image DNA endpoints accept a 16-character perceptual hash only. No image,
  bytes, or file is ever accepted or stored here.
* Incident records carry a SHA-256 integrity digest computed over a canonical,
  clearly defined payload. This digest lets a record be *verified* for
  accidental change; it does NOT make the database immutable or tamper-proof.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

router = APIRouter(tags=["mvp"])

# Environment-based configuration (no hardcoded secrets, sane default path).
_DEFAULT_DB = Path(__file__).resolve().parents[3] / "kelela_mvp.db"
DB_PATH = Path(os.environ.get("MVP_DATABASE_PATH", str(_DEFAULT_DB)))

PHASH_PATTERN = r"^[0-9a-fA-F]{16}$"
DEFAULT_MATCH_THRESHOLD = 10  # bits, out of 64


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS protected_hashes (
                id TEXT PRIMARY KEY,
                case_reference TEXT NOT NULL,
                phash TEXT NOT NULL,
                label TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                case_reference TEXT NOT NULL,
                threat_category TEXT NOT NULL,
                severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                original_text TEXT,
                language TEXT,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


_init_db()


def _case_reference() -> str:
    return f"KC-{uuid.uuid4().hex[:8].upper()}"


def _hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


# --------------------------------------------------------------------------- #
# Perceptual hashes (Image DNA)
# --------------------------------------------------------------------------- #


class HashCreate(BaseModel):
    phash: str = Field(..., description="16-char hexadecimal perceptual hash.")
    label: str | None = Field(default=None, max_length=200)

    @field_validator("phash")
    @classmethod
    def _validate_phash(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not re.match(PHASH_PATTERN, cleaned):
            raise ValueError(
                "phash must be a 16-character hexadecimal perceptual hash."
            )
        return cleaned


class HashCompare(BaseModel):
    phash: str
    threshold: int = Field(default=DEFAULT_MATCH_THRESHOLD, ge=0, le=64)

    @field_validator("phash")
    @classmethod
    def _validate_phash(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not re.match(PHASH_PATTERN, cleaned):
            raise ValueError(
                "phash must be a 16-character hexadecimal perceptual hash."
            )
        return cleaned


@router.post("/hashes")
def create_hash(payload: HashCreate) -> dict:
    record = {
        "id": str(uuid.uuid4()),
        "case_reference": _case_reference(),
        "phash": payload.phash,
        "label": payload.label,
        "created_at": _utc_now(),
    }
    with _connect() as conn:
        conn.execute(
            "INSERT INTO protected_hashes (id, case_reference, phash, label, created_at)"
            " VALUES (:id, :case_reference, :phash, :label, :created_at)",
            record,
        )
    return record


@router.get("/hashes")
def list_hashes() -> dict:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, case_reference, phash, label, created_at"
            " FROM protected_hashes ORDER BY created_at DESC"
        ).fetchall()
    items = [dict(row) for row in rows]
    return {"items": items, "total": len(items)}


@router.post("/hashes/compare")
def compare_hash(payload: HashCompare) -> dict:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, case_reference, phash, label, created_at"
            " FROM protected_hashes"
        ).fetchall()

    matches: list[dict] = []
    for row in rows:
        distance = _hamming(payload.phash, row["phash"])
        if distance <= payload.threshold:
            matches.append(
                {
                    "id": row["id"],
                    "case_reference": row["case_reference"],
                    "label": row["label"],
                    "phash": row["phash"],
                    "distance": distance,
                    "similarity_percent": round((1 - distance / 64) * 100),
                }
            )
    matches.sort(key=lambda item: item["distance"])
    return {
        "threshold": payload.threshold,
        "compared": len(rows),
        "matches": matches,
        "note": (
            "A close match is a similarity signal, not proof that an image was "
            "leaked or that a specific person is responsible."
        ),
    }


# --------------------------------------------------------------------------- #
# Incidents
# --------------------------------------------------------------------------- #

# Fields covered by the integrity digest. The payload is canonicalised with
# sorted keys and no extra whitespace so the digest is reproducible.
DIGEST_FIELDS = (
    "case_reference",
    "threat_category",
    "severity",
    "summary",
    "original_text",
    "language",
    "created_at",
)


def _canonical_payload(record: dict) -> str:
    subset = {key: record.get(key) for key in DIGEST_FIELDS}
    return json.dumps(subset, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(record: dict) -> str:
    return hashlib.sha256(_canonical_payload(record).encode("utf-8")).hexdigest()


class IncidentCreate(BaseModel):
    threat_category: str = Field(..., min_length=1, max_length=120)
    severity: str = Field(..., min_length=1, max_length=40)
    summary: str = Field(..., min_length=1, max_length=2000)
    original_text: str | None = Field(default=None, max_length=5000)
    language: str | None = Field(default=None, max_length=20)


def _incident_row(record: dict) -> dict:
    return {
        "id": record["id"],
        "case_reference": record["case_reference"],
        "threat_category": record["threat_category"],
        "severity": record["severity"],
        "summary": record["summary"],
        "language": record["language"],
        "sha256": record["sha256"],
        "created_at": record["created_at"],
    }


@router.post("/incidents")
def create_incident(payload: IncidentCreate) -> dict:
    record = {
        "id": str(uuid.uuid4()),
        "case_reference": _case_reference(),
        "threat_category": payload.threat_category,
        "severity": payload.severity,
        "summary": payload.summary,
        "original_text": payload.original_text,
        "language": payload.language,
        "created_at": _utc_now(),
    }
    record["sha256"] = _digest(record)

    with _connect() as conn:
        conn.execute(
            "INSERT INTO incidents (id, case_reference, threat_category, severity,"
            " summary, original_text, language, sha256, created_at)"
            " VALUES (:id, :case_reference, :threat_category, :severity, :summary,"
            " :original_text, :language, :sha256, :created_at)",
            record,
        )

    result = _incident_row(record)
    result["integrity"] = {
        "algorithm": "sha256",
        "sha256": record["sha256"],
        "note": (
            "Integrity digest for accidental-change detection only. It does not "
            "make storage immutable or tamper-proof."
        ),
    }
    return result


@router.get("/incidents")
def list_incidents() -> dict:
    # The list omits the raw original text to minimise exposure.
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, case_reference, threat_category, severity, summary,"
            " language, sha256, created_at FROM incidents ORDER BY created_at DESC"
        ).fetchall()
    items = [dict(row) for row in rows]
    return {"items": items, "total": len(items)}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> dict:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    record = dict(row)
    result = _incident_row(record)
    result["original_text"] = record["original_text"]
    result["integrity"] = {
        "algorithm": "sha256",
        "sha256": record["sha256"],
        "note": (
            "Integrity digest for accidental-change detection only. It does not "
            "make storage immutable or tamper-proof."
        ),
    }
    return result


@router.post("/incidents/{incident_id}/verify")
def verify_incident(incident_id: str) -> dict:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    record = dict(row)
    expected = record["sha256"]
    recomputed = _digest(record)
    return {
        "id": record["id"],
        "case_reference": record["case_reference"],
        "algorithm": "sha256",
        "stored": expected,
        "recomputed": recomputed,
        "matches": expected == recomputed,
        "note": (
            "A match confirms the stored record matches its digest right now. "
            "It is integrity verification, not a guarantee of tamper-proof "
            "storage."
        ),
    }
