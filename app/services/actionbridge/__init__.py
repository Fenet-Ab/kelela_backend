"""ActionBridge intelligence services (Phase 3).

Public entry point: :func:`analyze`, which runs the rule engine, optionally the
Gemini analysis, and combines them conservatively.
"""

from __future__ import annotations

from app.services.actionbridge.orchestrator import analyze

__all__ = ["analyze"]
