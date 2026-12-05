"""Telegram ShieldBot integration.

Honesty model
-------------
The bot is only ever reported as **connected** when a real
``TELEGRAM_BOT_TOKEN`` is present in the environment. When it is absent the
endpoints still work and answer, but every response is clearly labelled
``mode: "demo"`` so the interface never claims a live bot is running.

What the bot can and cannot do
-----------------------------
* It processes a text (or forwarded) message the bot is authorised to receive.
* It deliberately does **not** transcribe voice notes in this MVP.
* It can only surface a forward origin when Telegram itself exposes it on the
  update. Anonymous forwards carry no origin, and Kelela never guesses one.
* It passes text through the same ActionBridge classification used by the web
  app and returns a *sanitised* summary, a short safety checklist, and
  optionally a case reference.

Privacy
-------
The message text is analysed in memory only. It is never written to the
database, never logged, and never persisted.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field, field_validator

from app.core.config import get_settings
from app.schemas.actionbridge import (
    ActionBridgeAnalyzeRequest,
    ActionBridgeLanguage,
)
from app.services import actionbridge

router = APIRouter(prefix="/telegram", tags=["telegram"])

# Configuration is read per request so a token added at runtime is picked up
# without a code change. No secret is ever hardcoded.
BOT_TOKEN_ENV = "TELEGRAM_BOT_TOKEN"
WEBHOOK_SECRET_ENV = "TELEGRAM_WEBHOOK_SECRET"

_LANGUAGE_MAP = {
    "am": ActionBridgeLanguage.AM,
    "amh": ActionBridgeLanguage.AM,
    "en": ActionBridgeLanguage.EN,
    "eng": ActionBridgeLanguage.EN,
    "mixed": ActionBridgeLanguage.MIXED,
    "other": ActionBridgeLanguage.OTHER,
}

CHECKLIST_SIZE = 3

CONFIG_STEPS = [
    "Create a bot with @BotFather and copy the token.",
    "Set TELEGRAM_BOT_TOKEN in the backend environment.",
    "Expose the API over HTTPS and register the /api/telegram/webhook URL.",
    "Optionally set TELEGRAM_WEBHOOK_SECRET to verify incoming updates.",
]


def _bot_token() -> str | None:
    token = os.environ.get(BOT_TOKEN_ENV, "").strip()
    return token or None


def _is_connected() -> bool:
    return _bot_token() is not None


def _mode() -> str:
    return "live" if _is_connected() else "demo"


def _classify(text: str, language: str | None) -> dict[str, Any]:
    settings = get_settings()
    payload = ActionBridgeAnalyzeRequest(
        description=text,
        language=_LANGUAGE_MAP.get((language or "en").lower(), ActionBridgeLanguage.EN),
    )
    return actionbridge.analyze(payload, settings=settings)


def _build_reply(
    *,
    text: str,
    language: str | None,
    forwarded_from: str | None = None,
    create_case_reference: bool = False,
) -> dict[str, Any]:
    """Run one message through ActionBridge and shape a chat-sized reply."""
    analysis = _classify(text, language)

    checklist = [
        {"title": action.title, "detail": action.detail}
        for action in analysis.recommended_actions[:CHECKLIST_SIZE]
    ]

    reply: dict[str, Any] = {
        "ok": True,
        "mode": _mode(),
        "assessment": {
            "threat_category": analysis.category.value,
            "severity": analysis.digital_abuse_severity.value,
            "response_urgency": analysis.response_urgency.value,
            "physical_safety_status": analysis.physical_safety_status.value,
            "summary": analysis.explanation,
            "analysis_mode": analysis.analysis_mode.value,
            "disclaimer": analysis.disclaimer,
        },
        "safety_checklist": checklist,
        "forwarded_from": forwarded_from,
        "case_reference": (
            f"KC-{uuid.uuid4().hex[:8].upper()}" if create_case_reference else None
        ),
        "notes": [
            "A similarity or category result is a signal, not proof.",
            "The bot cannot see who sent an anonymous-forwarded message; "
            "Telegram does not expose a hidden identity and Kelela never "
            "guesses one.",
        ],
    }
    if not _is_connected():
        reply["notes"].append(
            "Demo mode: no TELEGRAM_BOT_TOKEN is configured, so this reply was "
            "produced locally for demonstration and no bot is connected."
        )
    return reply


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #


class TelegramMessage(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)
    language: str | None = Field(default=None, max_length=20)
    create_case_reference: bool = False

    @field_validator("text")
    @classmethod
    def _require_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A message is required.")
        return cleaned


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #


@router.get("/status")
def telegram_status() -> dict[str, Any]:
    """Report the honest connection state of the bot."""
    connected = _is_connected()
    return {
        "connected": connected,
        "mode": _mode(),
        "platform": "telegram",
        "capabilities": {
            "text": True,
            "forwarded": True,
            "voice_transcription": False,
        },
        "config_steps": CONFIG_STEPS,
        "notes": [
            "Connected means a TELEGRAM_BOT_TOKEN is configured on the backend.",
            "Forwarded messages only reveal an origin when Telegram exposes it.",
            "Anonymous forwards carry no origin and are never guessed.",
        ],
        "message": (
            "A bot token is configured. Updates sent to the registered webhook "
            "will be classified by ActionBridge."
            if connected
            else "No bot token is configured. The integration is running in "
            "clearly labelled demo mode with fictional samples."
        ),
    }


@router.post("/message")
def telegram_message(payload: TelegramMessage) -> dict[str, Any]:
    """Classify a single message (used by the demo UI and simple clients)."""
    return _build_reply(
        text=payload.text,
        language=payload.language,
        create_case_reference=payload.create_case_reference,
    )


def _extract_forward_origin(message: dict[str, Any]) -> str | None:
    """Return a forward origin only when Telegram actually provides one."""
    origin = message.get("forward_origin")
    if isinstance(origin, dict):
        origin_type = origin.get("type")
        if origin_type == "user":
            sender = origin.get("sender_user") or {}
            name = sender.get("first_name") or sender.get("username")
            if name:
                return f"user:{name}"
        if origin_type == "hidden_user":
            # Telegram intentionally withholds the original sender's identity.
            return "hidden_user:withheld_by_telegram"
        if origin_type == "channel":
            chat = origin.get("chat") or {}
            return f"channel:{chat.get('title', 'unknown')}"
        if origin_type == "chat":
            chat = origin.get("sender_chat") or {}
            return f"chat:{chat.get('title', 'unknown')}"
    # Legacy fields for older updates.
    if message.get("forward_from"):
        sender = message["forward_from"]
        name = sender.get("first_name") or sender.get("username")
        if name:
            return f"user:{name}"
    if message.get("forward_from_chat"):
        chat = message["forward_from_chat"]
        return f"chat:{chat.get('title', 'unknown')}"
    return None


@router.post("/webhook")
async def telegram_webhook(request: Request) -> dict[str, Any]:
    """Receive a Telegram update.

    Verifies the secret header when ``TELEGRAM_WEBHOOK_SECRET`` is set, then
    classifies the message text. Voice notes are acknowledged but not
    transcribed. The message body is never logged.
    """
    secret = os.environ.get(WEBHOOK_SECRET_ENV, "").strip()
    if secret:
        provided = request.headers.get("x-telegram-bot-api-secret-token", "")
        if provided != secret:
            return {"ok": False, "error": "unauthorised"}

    update = await request.json()
    message = update.get("message") or update.get("edited_message") or {}
    forwarded_from = _extract_forward_origin(message)

    text = message.get("text") or message.get("caption")
    if not text:
        if message.get("voice"):
            return {
                "ok": False,
                "mode": _mode(),
                "error": "voice_not_supported",
                "message": (
                    "Voice notes are not transcribed in this MVP. Please send "
                    "the message as text, or use the web app."
                ),
            }
        return {
            "ok": False,
            "mode": _mode(),
            "error": "no_text",
            "message": "No text was found in this update.",
        }

    return _build_reply(
        text=text,
        language=message.get("language_code"),
        forwarded_from=forwarded_from,
    )
