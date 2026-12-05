"""ActionBridge intelligence request/response schemas and shared enums.

These types describe the analysis contract only. Nothing defined here is
persisted: an ActionBridge analysis is computed in memory and returned to the
caller.

Phase 3.1 note
--------------
Risk is represented as four independent dimensions rather than a single score:

- ``DigitalAbuseSeverity``   how serious the technology-facilitated abuse looks.
- ``PhysicalSafetyStatus``   whether anything explicit points to physical harm.
- ``CoercionStatus``         whether pressure, demands, or blackmail are present.
- ``ResponseUrgency``        how soon the suggested next steps are worth acting on.

Keeping these apart is what stops a purely digital threat (for example
sextortion) from being presented as an immediate physical danger.
"""

from __future__ import annotations

import enum

from pydantic import BaseModel, Field, field_validator

# Absolute upper bound on a description. The effective limit is configurable
# lower (see ``ACTIONBRIDGE_MAX_DESCRIPTION_LENGTH``); this constant only stops
# pathologically large payloads from being parsed at all.
HARD_MAX_DESCRIPTION_LENGTH = 20_000


class ThreatCategory(str, enum.Enum):
    """The nine supported categories. Ambiguity maps to ``OTHER_OR_UNCERTAIN``."""

    SEXTORTION_OR_COERCION = "sextortion_or_coercion"
    THREATENED_INTIMATE_IMAGE_EXPOSURE = "threatened_intimate_image_exposure"
    NON_CONSENSUAL_IMAGE_SHARING = "non_consensual_image_sharing"
    DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE = (
        "doxxing_or_private_information_exposure"
    )
    IMPERSONATION = "impersonation"
    ONLINE_HARASSMENT = "online_harassment"
    STALKING_OR_TRACKING = "stalking_or_tracking"
    ACCOUNT_COMPROMISE = "account_compromise"
    OTHER_OR_UNCERTAIN = "other_or_uncertain"


class RiskLevel(str, enum.Enum):
    """Severity language for a single warning indicator.

    These are qualitative labels, never calibrated probabilities. Model output
    is never exposed as a percentage or confidence score.
    """

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    URGENT = "urgent"
    UNCERTAIN = "uncertain"


class DigitalAbuseSeverity(str, enum.Enum):
    """How serious the digital abuse appears, independent of physical safety.

    A serious digital threat (for example a threat to share intimate images)
    is *not* on its own a sign of physical danger.
    """

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    UNCERTAIN = "uncertain"


class PhysicalSafetyStatus(str, enum.Enum):
    """Whether anything explicit points to a risk of physical harm.

    Kelela only raises this from explicit, relevant information: a stated
    threat to physically hurt the person, an intention to come to their
    location to cause harm, a credible threat of immediate violence, or the
    person saying they are in danger now. Coercion, image threats, financial
    demands, repeated messages, or multiple fake accounts never raise it on
    their own.
    """

    NO_INDICATION = "no_indication"
    POSSIBLE_CONCERN = "possible_concern"
    IMMEDIATE_DANGER = "immediate_danger"
    UNCERTAIN = "uncertain"


class CoercionStatus(str, enum.Enum):
    """Whether pressure, demands, or blackmail are present."""

    NONE_DETECTED = "none_detected"
    POSSIBLE_COERCION = "possible_coercion"
    ACTIVE_COERCION = "active_coercion"
    UNCERTAIN = "uncertain"


class ResponseUrgency(str, enum.Enum):
    """How soon the suggested next steps are worth acting on.

    ``URGENT`` is reserved for a supported physical-safety indication. Serious
    digital abuse without an explicit physical threat is ``PROMPT`` at most.
    """

    ROUTINE = "routine"
    PROMPT = "prompt"
    URGENT = "urgent"


class RecommendationCategory(str, enum.Enum):
    """The kind of action a recommendation belongs to."""

    IMMEDIATE_SAFETY = "immediate_safety"
    COMMUNICATION = "communication"
    EVIDENCE_PRESERVATION = "evidence_preservation"
    ACCOUNT_SECURITY = "account_security"
    PRIVACY_PROTECTION = "privacy_protection"
    PLATFORM_REPORTING = "platform_reporting"
    HUMAN_SUPPORT = "human_support"
    CASE_PREPARATION = "case_preparation"


class PathwayId(str, enum.Enum):
    """Stable identifiers for the five response pathways."""

    PROTECT_ACCOUNTS = "protect_accounts"
    ORGANIZE_INCIDENT = "organize_incident"
    FIND_SUPPORT = "find_support"
    REPORT_CONTENT = "report_content"
    NOT_READY = "not_ready"


class ActionBridgeLanguage(str, enum.Enum):
    AM = "am"
    EN = "en"
    MIXED = "mixed"
    OTHER = "other"


class AnalysisMode(str, enum.Enum):
    """How the result was produced, so the UI can label its limits honestly.

    ``FULL``        - rule engine plus a successful AI (Gemini) analysis.
    ``RULE_ONLY``   - rule engine only; the AI provider was unavailable, timed
                      out, or returned unusable output. Limited guidance.
    """

    FULL = "full"
    RULE_ONLY = "rule_only"


class ActionBridgeContext(BaseModel):
    """Optional structured context (the four frontend safety questions)."""

    situation: str | None = Field(default=None, max_length=40)
    immediate_danger: bool | None = None
    threatened_physical_harm: bool | None = None
    demands_made: bool | None = None
    content_already_shared: bool | None = None


class ActionBridgeAnalyzeRequest(BaseModel):
    description: str = Field(min_length=1, max_length=HARD_MAX_DESCRIPTION_LENGTH)
    language: ActionBridgeLanguage = ActionBridgeLanguage.EN
    context: ActionBridgeContext | None = None

    @field_validator("description")
    @classmethod
    def _require_meaningful_description(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("A description is required.")
        return cleaned


class WarningIndicator(BaseModel):
    id: str
    label: str
    detail: str
    severity: RiskLevel


class RecommendedAction(BaseModel):
    """A single, self-contained suggested action.

    ``priority`` orders actions (1 = first). ``detail`` is the short
    explanation; ``reason`` says why this action is relevant to *this*
    situation. ``completed`` is an optional, caller-managed state.
    """

    id: str
    title: str
    detail: str
    priority: int = Field(ge=1)
    category: RecommendationCategory
    reason: str
    completed: bool = False


class ResponsePathway(BaseModel):
    """A larger route the person can choose after reading the assessment.

    A pathway is offered, never imposed. ``available`` is false when the
    pathway exists but is not the most relevant for the detected situation;
    the person may still open it.
    """

    id: PathwayId
    title: str
    description: str
    why_it_may_help: str
    next_steps: list[str]
    relevant_categories: list[ThreatCategory]
    available: bool


class ActionBridgeAnalysis(BaseModel):
    category: ThreatCategory
    digital_abuse_severity: DigitalAbuseSeverity
    physical_safety_status: PhysicalSafetyStatus
    coercion_status: CoercionStatus
    response_urgency: ResponseUrgency
    explanation: str
    warning_indicators: list[WarningIndicator]
    risk_reasons: list[str]
    recommended_actions: list[RecommendedAction]
    human_support_recommended: bool
    response_pathways: list[ResponsePathway]
    analysis_mode: AnalysisMode
    language: ActionBridgeLanguage
    disclaimer: str
