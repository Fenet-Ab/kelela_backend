"""ActionBridge orchestration: combine the rule engine and the AI analysis.

Phase 3.1 keeps four risk dimensions independent:

- digital abuse severity (``DigitalAbuseSeverity``)
- physical safety status (``PhysicalSafetyStatus``)
- coercion status (``CoercionStatus``)
- response urgency (``ResponseUrgency``), derived from the other three

Combination rules (all deliberately conservative):

- The rule engine is authoritative for immediate physical danger. The AI may
  never create an immediate-danger classification on its own, and it may never
  downgrade one the rules detected. Only explicit information (a rule keyword
  or the structured immediate-danger answer) can raise that dimension.
- The AI may not override a category the rules detected.
- Digital severity and coercion take the more cautious of the two inputs.
- Response urgency is derived from the combined dimensions, so ``urgent`` is
  only possible when the physical-safety dimension supports it. A serious
  digital threat without an explicit physical threat is at most ``prompt``.
- Recommendations keep the rule safety floor, are de-duplicated, and never add
  a physical-safety action unless the physical dimension warrants one.
- When the AI is unavailable, timed out, or returned unusable output, the
  endpoint returns rule-only guidance explicitly labelled as limited.

Nothing here is persisted. The description is used in memory only.
"""

from __future__ import annotations

from app.core.config import Settings
from app.core.exceptions import ValidationError
from app.schemas.actionbridge import (
    ActionBridgeAnalysis,
    ActionBridgeAnalyzeRequest,
    ActionBridgeLanguage,
    AnalysisMode,
    CoercionStatus,
    DigitalAbuseSeverity,
    PhysicalSafetyStatus,
    RecommendationCategory,
    RecommendedAction,
    ThreatCategory,
    WarningIndicator,
)
from app.services.actionbridge import gemini as gemini_service
from app.services.actionbridge.guidance import build_rule_actions
from app.services.actionbridge.indicators import (
    COERCION_RANK,
    DIGITAL_RANK,
    PHYSICAL_RANK,
    RuleResult,
    derive_response_urgency,
    evaluate_rules,
)
from app.services.actionbridge.localization import (
    CATEGORY_EXPLANATION,
    DISCLAIMER,
    LIMITED_GUIDANCE_NOTE,
    Localized,
    resolve,
)
from app.services.actionbridge.pathways import build_pathways

_NOT_ENOUGH_DETAIL: Localized = {
    ActionBridgeLanguage.EN: (
        "There was not enough detail to identify specific warning indicators, "
        "so the risk level is left unstated rather than guessed."
    ),
    ActionBridgeLanguage.AM: (
        "ልዩ የማስጠንቀቂያ ምልክቶችን ለመለየት በቂ ዝርዝር አልነበረም፤ ስለዚህ የአደጋው "
        "ደረጃ ከመገመት ይልቅ አልተገለጸም።"
    ),
}

# Rule action ids that are generic (not tied to a detected category). These are
# replaced by the AI's situation-specific steps when the AI is available.
_GENERAL_ACTION_IDS = frozenset(
    {
        "act-preserve",
        "act-account-security",
        "act-platform-report",
        "act-trusted-person",
    }
)

# The physical-safety states that justify a physical-safety recommendation.
_PHYSICAL_STATES_WITH_ACTIONS = frozenset(
    {
        PhysicalSafetyStatus.IMMEDIATE_DANGER,
        PhysicalSafetyStatus.POSSIBLE_CONCERN,
    }
)


def analyze(
    payload: ActionBridgeAnalyzeRequest, *, settings: Settings
) -> ActionBridgeAnalysis:
    """Produce an ActionBridge analysis. Raises ``ValidationError`` if too long."""
    description = payload.description
    if len(description) > settings.actionbridge_max_description_length:
        raise ValidationError(
            "The description is too long to analyse. Please shorten it.",
            details=[
                {
                    "field": "description",
                    "message": (
                        "Must be at most "
                        f"{settings.actionbridge_max_description_length} "
                        "characters."
                    ),
                }
            ],
        )

    language = payload.language
    context = payload.context

    rules = evaluate_rules(description, language=language, context=context)
    ai = gemini_service.analyze(
        description, language=language, context=context, settings=settings
    )

    if ai is None:
        return _rule_only(rules, language)
    return _combined(rules, ai, language)


# --------------------------------------------------------------------------- #
# Rule-only fallback                                                          #
# --------------------------------------------------------------------------- #
def _rule_only(
    rules: RuleResult, language: ActionBridgeLanguage
) -> ActionBridgeAnalysis:
    explanation = (
        f"{resolve(LIMITED_GUIDANCE_NOTE, language)}\n\n"
        f"{resolve(CATEGORY_EXPLANATION[rules.category], language)}"
    )
    return ActionBridgeAnalysis(
        category=rules.category,
        digital_abuse_severity=rules.digital_abuse_severity,
        physical_safety_status=rules.physical_safety_status,
        coercion_status=rules.coercion_status,
        response_urgency=rules.response_urgency,
        explanation=explanation,
        warning_indicators=list(rules.indicators),
        risk_reasons=_reasons_or_default(rules, language),
        recommended_actions=build_rule_actions(rules, language),
        human_support_recommended=rules.human_support_recommended,
        response_pathways=_pathways(rules, language),
        analysis_mode=AnalysisMode.RULE_ONLY,
        language=language,
        disclaimer=resolve(DISCLAIMER, language),
    )


# --------------------------------------------------------------------------- #
# Combined result                                                             #
# --------------------------------------------------------------------------- #
def _combined(
    rules: RuleResult,
    ai: gemini_service.GeminiAssessment,
    language: ActionBridgeLanguage,
) -> ActionBridgeAnalysis:
    category = _combine_category(rules.category, ai.category)
    digital = _combine_digital(
        rules.digital_abuse_severity, ai.digital_abuse_severity
    )
    physical = _combine_physical(
        rules.physical_safety_status, ai.physical_safety_status
    )
    coercion = _combine_coercion(rules.coercion_status, ai.coercion_status)
    urgency = derive_response_urgency(
        physical=physical, digital=digital, coercion=coercion
    )

    explanation = ai.explanation.strip() or resolve(
        CATEGORY_EXPLANATION[category], language
    )

    human_support = (
        rules.human_support_recommended
        or ai.human_support_recommended
        or physical in _PHYSICAL_STATES_WITH_ACTIONS
        or digital is DigitalAbuseSeverity.HIGH
        or coercion is CoercionStatus.ACTIVE_COERCION
    )

    return ActionBridgeAnalysis(
        category=category,
        digital_abuse_severity=digital,
        physical_safety_status=physical,
        coercion_status=coercion,
        response_urgency=urgency,
        explanation=explanation,
        warning_indicators=_merge_indicators(rules, ai),
        risk_reasons=_merge_reasons(rules, ai, language),
        recommended_actions=_merge_actions(
            rules, ai, language, physical=physical
        ),
        human_support_recommended=human_support,
        response_pathways=build_pathways(
            category=category,
            digital=digital,
            physical=physical,
            coercion=coercion,
            language=language,
        ),
        analysis_mode=AnalysisMode.FULL,
        language=language,
        disclaimer=resolve(DISCLAIMER, language),
    )


def _pathways(rules: RuleResult, language: ActionBridgeLanguage):
    return build_pathways(
        category=rules.category,
        digital=rules.digital_abuse_severity,
        physical=rules.physical_safety_status,
        coercion=rules.coercion_status,
        language=language,
    )


def _combine_category(
    rule_category: ThreatCategory, ai_category: ThreatCategory
) -> ThreatCategory:
    # The rules only vote when a concrete signal matched; otherwise they report
    # other_or_uncertain, which the AI is allowed to replace.
    if rule_category is ThreatCategory.OTHER_OR_UNCERTAIN:
        return ai_category
    if ai_category is ThreatCategory.OTHER_OR_UNCERTAIN:
        return rule_category
    # Both specific: keep the rule category. The AI may not override a detected
    # signal; its indicators are still included below.
    return rule_category


def _more_cautious(rule_rank: int, ai_rank: int, rule_value, ai_value):
    return rule_value if rule_rank >= ai_rank else ai_value


def _combine_digital(
    rule: DigitalAbuseSeverity, ai: DigitalAbuseSeverity
) -> DigitalAbuseSeverity:
    return _more_cautious(DIGITAL_RANK[rule], DIGITAL_RANK[ai], rule, ai)


def _combine_coercion(
    rule: CoercionStatus, ai: CoercionStatus
) -> CoercionStatus:
    return _more_cautious(COERCION_RANK[rule], COERCION_RANK[ai], rule, ai)


def _combine_physical(
    rule: PhysicalSafetyStatus, ai: PhysicalSafetyStatus
) -> PhysicalSafetyStatus:
    """Combine the physical-safety dimension without letting the model invent danger.

    Rules are authoritative for immediate danger. The model is capped at
    ``possible_concern`` so it can flag a concern but can never manufacture an
    immediate-danger classification; only an explicit signal can do that. The
    model can never downgrade what the rules detected either.
    """
    if rule is PhysicalSafetyStatus.IMMEDIATE_DANGER:
        return PhysicalSafetyStatus.IMMEDIATE_DANGER

    capped_ai = ai
    if capped_ai is PhysicalSafetyStatus.IMMEDIATE_DANGER:
        capped_ai = PhysicalSafetyStatus.POSSIBLE_CONCERN

    if PHYSICAL_RANK[capped_ai] > PHYSICAL_RANK[rule]:
        return capped_ai
    return rule


def _merge_indicators(
    rules: RuleResult, ai: gemini_service.GeminiAssessment
) -> list[WarningIndicator]:
    merged: list[WarningIndicator] = list(rules.indicators)
    seen = {indicator.label.casefold() for indicator in merged}
    for index, indicator in enumerate(ai.warning_indicators):
        label = indicator.label.strip()
        if not label or label.casefold() in seen:
            continue
        seen.add(label.casefold())
        merged.append(
            WarningIndicator(
                id=f"ai-indicator-{index + 1}",
                label=label,
                detail=indicator.detail.strip(),
                severity=indicator.severity,
            )
        )
    return merged


def _merge_reasons(
    rules: RuleResult,
    ai: gemini_service.GeminiAssessment,
    language: ActionBridgeLanguage,
) -> list[str]:
    merged = list(rules.risk_reasons)
    seen = {reason.casefold() for reason in merged}
    for reason in ai.risk_reasons:
        text = reason.strip()
        if not text or text.casefold() in seen:
            continue
        seen.add(text.casefold())
        merged.append(text)
    if not merged:
        merged = [resolve(_NOT_ENOUGH_DETAIL, language)]
    return merged


def _merge_actions(
    rules: RuleResult,
    ai: gemini_service.GeminiAssessment,
    language: ActionBridgeLanguage,
    *,
    physical: PhysicalSafetyStatus,
) -> list[RecommendedAction]:
    """Keep rule safety actions as a floor, then add the AI's specific steps.

    De-duplicates by id and by title, assigns contiguous priorities, and drops
    any AI action in the immediate-safety category when the physical-safety
    dimension does not warrant one, so a purely digital threat is never given
    physical-safety instructions.
    """
    rule_actions = build_rule_actions(rules, language)
    # Safety floor: the physical-safety action (when relevant) and the rule's
    # category-specific step always stay. The generic rule actions are dropped
    # in favour of the AI's more situational steps.
    floor = [
        action
        for action in rule_actions
        if action.id not in _GENERAL_ACTION_IDS
    ]

    physical_relevant = physical in _PHYSICAL_STATES_WITH_ACTIONS

    ordered: list[RecommendedAction] = []
    seen_ids: set[str] = set()
    seen_titles: set[str] = set()

    def _add(action: RecommendedAction) -> None:
        title_key = action.title.strip().casefold()
        if not title_key or title_key in seen_titles or action.id in seen_ids:
            return
        seen_titles.add(title_key)
        seen_ids.add(action.id)
        ordered.append(
            RecommendedAction(
                id=action.id,
                title=action.title.strip(),
                detail=action.detail.strip(),
                priority=len(ordered) + 1,
                category=action.category,
                reason=action.reason.strip(),
            )
        )

    for action in floor:
        _add(action)

    ai_actions = [
        action
        for action in ai.recommended_actions
        if physical_relevant
        or action.category is not RecommendationCategory.IMMEDIATE_SAFETY
    ]

    if ai_actions:
        for index, action in enumerate(ai_actions):
            _add(
                RecommendedAction(
                    id=f"ai-action-{index + 1}",
                    title=action.title,
                    detail=action.detail,
                    priority=index + 1,
                    category=action.category,
                    reason=action.reason,
                )
            )
    else:
        # The AI returned no usable actions: fall back to the full rule list.
        for action in rule_actions:
            _add(action)
    return ordered


def _reasons_or_default(
    rules: RuleResult, language: ActionBridgeLanguage
) -> list[str]:
    if rules.risk_reasons:
        return list(rules.risk_reasons)
    return [resolve(_NOT_ENOUGH_DETAIL, language)]
