"""Rule-based, localised recommended actions used by the fallback path and as
a safety floor when the AI analysis is available.

Design notes (Phase 3.1)
------------------------
- Every action carries a stable ``id``, a category, and a short ``reason`` that
  explains why it is relevant to this situation.
- Physical-safety actions are only produced when the physical-safety dimension
  warrants them. A serious digital threat on its own never produces one.
- Evidence-preservation advice always carries a safety qualification, because
  saving copies on a compromised device can itself be risky.
- Nothing guarantees an outcome, and nothing tells the person to confront
  whoever is causing harm.

Actions never name a specific organisation, helpline, number, or law, and never
assume the person's device is safe.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas.actionbridge import (
    ActionBridgeLanguage,
    PhysicalSafetyStatus,
    RecommendationCategory,
    RecommendedAction,
    ThreatCategory,
)
from app.services.actionbridge.indicators import RuleResult
from app.services.actionbridge.localization import Localized, resolve


@dataclass(frozen=True)
class _Action:
    id: str
    title: Localized
    detail: Localized
    category: RecommendationCategory
    reason: Localized


# --------------------------------------------------------------------------- #
# Physical-safety actions (only used when the safety dimension warrants them)  #
# --------------------------------------------------------------------------- #
_IMMEDIATE_SAFETY = _Action(
    id="act-immediate-safety",
    category=RecommendationCategory.IMMEDIATE_SAFETY,
    title={
        ActionBridgeLanguage.EN: "Prioritise your physical safety right now",
        ActionBridgeLanguage.AM: "አሁን የአካል ደህንነትዎን ቀድም ያድርጉ",
    },
    detail={
        ActionBridgeLanguage.EN: (
            "If you feel you are in danger, try to get to a place you consider "
            "safer, and consider contacting a trusted person or local "
            "emergency assistance. Do not assume the device you are using is "
            "safe or private."
        ),
        ActionBridgeLanguage.AM: (
            "አደጋ ላይ ነኝ ብለው ካሰቡ፣ ይበልጥ ደህንነቱ የተጠበቀ ቦታ ለመድረስ ይሞክሩ፣ "
            "የሚተማመኑበትን ሰው ወይም የአካባቢውን የአደጋ ጊዜ እርዳታ ማግኘት "
            "ያስቡ። እየተጠቀሙበት ያለው መሣሪያ ደህንነቱ የተጠበቀ ነው ብለው "
            "አያስቡ።"
        ),
    },
    reason={
        ActionBridgeLanguage.EN: (
            "Your description included something that may point to a physical "
            "danger, so this comes before anything else."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻዎ የአካል አደጋን የሚያመላክት ነገር ስለያዘ ይህ ከሁሉም በፊት ይመጣል።"
        ),
    },
)

_PHYSICAL_CAUTION = _Action(
    id="act-physical-caution",
    category=RecommendationCategory.IMMEDIATE_SAFETY,
    title={
        ActionBridgeLanguage.EN: "Take the physical-safety concern seriously",
        ActionBridgeLanguage.AM: "የአካል ደህንነት ጉዳዩን በቁም ነገር ይመልከቱ",
    },
    detail={
        ActionBridgeLanguage.EN: (
            "A threat of physical harm was described. Consider telling someone "
            "you trust where you are, and think about a place you could go if "
            "you needed to. You decide what, if anything, to do."
        ),
        ActionBridgeLanguage.AM: (
            "የአካል ጉዳት ማስፈራሪያ ተገልጿል። የሚተማመኑበትን ሰው የሚገኙበትን ቦታ "
            "ማሳወቅ ያስቡ፣ አስፈላጊ ከሆነም መሄድ የሚችሉበትን ቦታ ያስቡ። "
            "ምን ማድረግ እንዳለብዎ የእርስዎ ምርጫ ነው።"
        ),
    },
    reason={
        ActionBridgeLanguage.EN: (
            "A threat of physical harm was mentioned, so a little planning may "
            "help even though nothing may come of it."
        ),
        ActionBridgeLanguage.AM: (
            "የአካል ጉዳት ማስፈራሪያ ስለተጠቀሰ፣ ምንም ባይሆንም ትንሽ ዝግጅት ሊረዳ ይችላል።"
        ),
    },
)


# --------------------------------------------------------------------------- #
# General actions                                                             #
# --------------------------------------------------------------------------- #
_GENERAL: tuple[_Action, ...] = (
    _Action(
        id="act-preserve",
        category=RecommendationCategory.EVIDENCE_PRESERVATION,
        title={
            ActionBridgeLanguage.EN: "Keep a copy of what happened — only if it is safe",
            ActionBridgeLanguage.AM: "የተከሰተውን ቅጂ ያስቀምጡ — ደህንነቱ የተጠበቀ ከሆነ ብቻ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "If it is safe to do so on the device you are using, save the "
                "original messages, posts, or profiles rather than retyping "
                "them, including account names and dates where visible. If "
                "saving could put you at risk, it is completely fine to skip "
                "this."
            ),
            ActionBridgeLanguage.AM: (
                "እየተጠቀሙበት ባለው መሣሪያ ላይ ደህንነቱ የተጠበቀ ከሆነ፣ የመጀመሪያውን "
                "መልዕክቶች፣ ልጥፎች ወይም ገጾች እንደገና ከመጻፍ ይልቅ እንዳሉ "
                "ያስቀምጡ። ማስቀመጥ አደጋ ሊያስከትል ከሆነ መተው ፈጽሞ የተለመደ ነው።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Records can help later, but only you can judge whether saving "
                "them is safe on your device."
            ),
            ActionBridgeLanguage.AM: (
                "መዝገቦች በኋላ ሊረዱ ይችላሉ፣ ነገር ግን በመሣሪያዎ ላይ ማስቀመጥ "
                "ደህንነቱ የተጠበቀ መሆኑን የሚወስኑት እርስዎ ብቻ ነዎት።"
            ),
        },
    ),
    _Action(
        id="act-account-security",
        category=RecommendationCategory.ACCOUNT_SECURITY,
        title={
            ActionBridgeLanguage.EN: "Secure the accounts involved",
            ActionBridgeLanguage.AM: "የተሳተፉትን መለያዎች ይጠብቁ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Change the password on the accounts involved, starting with "
                "your email address, and turn on two-factor authentication so a "
                "password alone is not enough. Check for devices you do not "
                "recognise."
            ),
            ActionBridgeLanguage.AM: (
                "የተሳተፉትን መለያዎች የይለፍ ቃል ይቀይሩ፣ ከኢሜይል አድራሻዎ ይጀምሩ፣ "
                "እና የሁለት-ደረጃ ማረጋገጫ ያብሩ። የማያውቋቸውን መሣሪያዎች ይመልከቱ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Regaining and holding the account is a practical first step "
                "when someone may still have access."
            ),
            ActionBridgeLanguage.AM: (
                "ሌላ ሰው መዳረሻ ሊኖረው ሲችል መለያውን መመለስና መጠበቅ "
                "ተግባራዊ የመጀመሪያ እርምጃ ነው።"
            ),
        },
    ),
    _Action(
        id="act-platform-report",
        category=RecommendationCategory.PLATFORM_REPORTING,
        title={
            ActionBridgeLanguage.EN: "Review the platform's reporting options",
            ActionBridgeLanguage.AM: "የመስመር ላይ ገጹን የማሳወቂያ አማራጮች ይመልከቱ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Most platforms have a reporting route for threats, "
                "harassment, and impersonation. Reporting and blocking are "
                "separate choices, and you can do either without the other."
            ),
            ActionBridgeLanguage.AM: (
                "አብዛኞቹ መስመር ላይ ገጾች ለማስፈራሪያ፣ ለትንኮሳና ለማንነት ማስመሰል "
                "የማሳወቂያ መንገድ አላቸው። ማሳወቅና መከልከል የተለያዩ ምርጫዎች "
                "ናቸው፤ አንዱን ያለሌላው ማድረግ ይችላሉ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Platforms have their own processes, and reviewing them does "
                "not commit you to reporting."
            ),
            ActionBridgeLanguage.AM: (
                "ገጾች የራሳቸው ሂደት አላቸው፤ መመልከታቸው ለማሳወቅ አያስገድድዎትም።"
            ),
        },
    ),
    _Action(
        id="act-trusted-person",
        category=RecommendationCategory.HUMAN_SUPPORT,
        title={
            ActionBridgeLanguage.EN: "Consider telling someone you trust",
            ActionBridgeLanguage.AM: "የሚተማመኑበትን ሰው ማንገር ያስቡ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "You do not have to handle this alone. Sharing what is "
                "happening with one person you trust can help, if it feels safe "
                "to do so."
            ),
            ActionBridgeLanguage.AM: (
                "ይህን ብቻዎንት መሸከም የለብዎትም። ደህንነቱ የተጠበቀ ከሆነ፣ "
                "የሚተማመኑበትን አንድ ሰው ማንገር ሊረዳ ይችላል።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Support from one trusted person often makes the next steps "
                "easier to carry."
            ),
            ActionBridgeLanguage.AM: (
                "ከአንድ የሚተማመኑበት ሰው የሚገኝ ድጋፍ ቀጣይ እርምጃዎችን "
                "ማሸነፍ ያመቻቻል።"
            ),
        },
    ),
)


# --------------------------------------------------------------------------- #
# Category-specific actions                                                   #
# --------------------------------------------------------------------------- #
_BY_CATEGORY: dict[ThreatCategory, _Action] = {
    ThreatCategory.SEXTORTION_OR_COERCION: _Action(
        id="act-no-payment",
        category=RecommendationCategory.COMMUNICATION,
        title={
            ActionBridgeLanguage.EN: "Do not send money, images, or payment",
            ActionBridgeLanguage.AM: "ገንዘብ፣ ምስል ወይም ክፍያ አይላኩ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Meeting a demand does not reliably stop it and can lead to "
                "more demands. You are not obliged to comply with any of it, "
                "and you do not have to reply."
            ),
            ActionBridgeLanguage.AM: (
                "ጥያቄውን መፈጸም ሁኔታውን በእርግጠኝነት አያስቆመውም፣ ተጨማሪ ጥያቄዎችንም "
                "ሊያስከትል ይችላል። ምንም ማድረግ ግዴታዎ አይደለም።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "A demand for money or images was described, and compliance "
                "does not reliably end the pressure."
            ),
            ActionBridgeLanguage.AM: (
                "የገንዘብ ወይም የምስል ጥያቄ ስለተገለጸ፣ መፈጸም ጫናውን በእርግጠኝነት "
                "አያስቆመውም።"
            ),
        },
    ),
    ThreatCategory.THREATENED_INTIMATE_IMAGE_EXPOSURE: _Action(
        id="act-do-not-negotiate",
        category=RecommendationCategory.COMMUNICATION,
        title={
            ActionBridgeLanguage.EN: "Do not negotiate or send more content",
            ActionBridgeLanguage.AM: "አይደራደሩ፣ ተጨማሪ ይዘትም አይላኩ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "You do not need to provide any image or proof. Keep the "
                "threat itself, since it may matter later, and you are free not "
                "to respond at all."
            ),
            ActionBridgeLanguage.AM: (
                "ምንም ምስል ወይም ማስረጃ ማቅረብ አያስፈልግዎትም። ማስፈራሪያውን ራሱን "
                "ያስቀምጡ፤ በኋላ ጠቃሚ ሊሆን ይችላል።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "A threat to share private images was described, and providing "
                "more content or proof tends to increase the pressure rather "
                "than end it."
            ),
            ActionBridgeLanguage.AM: (
                "የግል ምስል የማጋራት ማስፈራሪያ ስለተገለጸ፣ ተጨማሪ ይዘት መስጠት "
                "ጫናውን ከማስቆም ይልቅ ሊያባብሰው ይችላል።"
            ),
        },
    ),
    ThreatCategory.NON_CONSENSUAL_IMAGE_SHARING: _Action(
        id="act-shared-report",
        category=RecommendationCategory.PLATFORM_REPORTING,
        title={
            ActionBridgeLanguage.EN: "Look at removal and reporting options",
            ActionBridgeLanguage.AM: "የማስወገድና የማሳወቅ አማራጮችን ይመልከቱ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Check where the content appears and what each platform offers "
                "for non-consensual images. Kelela cannot remove content or "
                "guarantee removal, and you decide whether to pursue it."
            ),
            ActionBridgeLanguage.AM: (
                "ይዘቱ የሚታይበትን ቦታና እያንዳንዱ ገጽ ያለፈቃድ ምስሎችን "
                "ለማስወገድ የሚያቀርበውን ይመልከቱ። ከለላ ማስወገድን ማረጋገጥ "
                "አይችልም፤ ለመከተል አለመከተል የእርስዎ ምርጫ ነው።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Content appears to have been shared already, so platform "
                "options are the relevant next area to review."
            ),
            ActionBridgeLanguage.AM: (
                "ይዘት አስቀድሞ የተካፈለ ስለሚመስል፣ የመስመር ላይ ገጹ አማራጮች "
                "ቀጣዩ ተገቢ ጉዳይ ናቸው።"
            ),
        },
    ),
    ThreatCategory.DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE: _Action(
        id="act-limit-exposure",
        category=RecommendationCategory.PRIVACY_PROTECTION,
        title={
            ActionBridgeLanguage.EN: "Reduce how easily your details are found",
            ActionBridgeLanguage.AM: "ዝርዝሮችዎ በቀላሉ እንዳይገኙ ይቀንሱ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Review what is publicly visible on your profiles and accounts, "
                "and limit who can see location, contact, and personal "
                "information."
            ),
            ActionBridgeLanguage.AM: (
                "በገጾችዎና መለያዎችዎ ላይ በይፋ የሚታየውን ይመልከቱ፣ ቦታን፣ የመገኛ "
                "ዝርዝርንና የግል መረጃን ማን ማየት እንደሚችል ይገድቡ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Personal details may have been exposed, so limiting what is "
                "publicly reachable is the relevant step."
            ),
            ActionBridgeLanguage.AM: (
                "የግል ዝርዝሮች የተጋለጡ ስለሚችሉ፣ በይፋ የሚገኘውን መገደብ "
                "ተገቢው እርምጃ ነው።"
            ),
        },
    ),
    ThreatCategory.IMPERSONATION: _Action(
        id="act-report-impersonation",
        category=RecommendationCategory.PLATFORM_REPORTING,
        title={
            ActionBridgeLanguage.EN: "Report the account using your identity",
            ActionBridgeLanguage.AM: "ማንነትዎን የሚጠቀመውን አካውንት ያሳውቁ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Most platforms have a specific process for impersonation. "
                "Consider telling people you trust, so they are not misled by "
                "the fake account."
            ),
            ActionBridgeLanguage.AM: (
                "አብዛኞቹ ገጾች ለማንነት ማስመሰል ልዩ ሂደት አላቸው። "
                "የሚተማመኑባቸውን ሰዎች ማንገር ያስቡ፤ በውሸት አካውንቱ እንዳይሳሳቱ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "An account appears to be using your identity, and platforms "
                "have a route for exactly that."
            ),
            ActionBridgeLanguage.AM: (
                "አንድ አካውንት ማንነትዎን እየተጠቀመ ስለሚመስል፣ ገጾች "
                "ለዚሁ የተዘጋጀ መንገድ አላቸው።"
            ),
        },
    ),
    ThreatCategory.ACCOUNT_COMPROMISE: _Action(
        id="act-regain-access",
        category=RecommendationCategory.ACCOUNT_SECURITY,
        title={
            ActionBridgeLanguage.EN: "Regain control of the account",
            ActionBridgeLanguage.AM: "የመለያውን ቁጥጥር ይመልሱ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Start with your email address, then change passwords, sign out "
                "unrecognised devices, and turn on two-factor authentication."
            ),
            ActionBridgeLanguage.AM: (
                "ከኢሜይል አድራሻዎ ይጀምሩ፣ ቀጥሎ የይለፍ ቃሎችን ይቀይሩ፣ "
                "የማይታወቁ መሣሪያዎችን ይውጡ፣ የሁለት-ደረጃ ማረጋገጫ ያብሩ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Someone may have access to your account, so regaining control "
                "comes before anything else."
            ),
            ActionBridgeLanguage.AM: (
                "ሌላ ሰው መለያዎን መድረስ ስለሚችል፣ ቁጥጥሩን መመለስ "
                "ከሁሉም በፊት ይመጣል።"
            ),
        },
    ),
    ThreatCategory.STALKING_OR_TRACKING: _Action(
        id="act-check-tracking",
        category=RecommendationCategory.PRIVACY_PROTECTION,
        title={
            ActionBridgeLanguage.EN: "Check how you can be tracked",
            ActionBridgeLanguage.AM: "እንዴት እንደሚከታተሉዎት ያረጋግጡ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Review location sharing, unfamiliar devices or apps, and who "
                "has access to your accounts. Trusted people can help you check "
                "if it is hard to do alone."
            ),
            ActionBridgeLanguage.AM: (
                "የቦታ መጋራትን፣ የማያውቋቸውን መሣሪያዎች ወይም መተግባሪያዎችን፣ "
                "መለያዎችዎን ማን ማግኘት እንደሚችል ይመልከቱ። "
                "ብቻዎን ከባድ ከሆነ የሚተማመኑባቸው ሰዎች ሊረዱዎት ይችላሉ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Monitoring or tracking was described, so reviewing how you can "
                "be located is the relevant step."
            ),
            ActionBridgeLanguage.AM: (
                "መከታተል ስለተገለጸ፣ እንዴት እንደሚገኙ መመልከት ተገቢው እርምጃ ነው።"
            ),
        },
    ),
    ThreatCategory.ONLINE_HARASSMENT: _Action(
        id="act-block-and-record",
        category=RecommendationCategory.COMMUNICATION,
        title={
            ActionBridgeLanguage.EN: "Use blocking, muting, and records",
            ActionBridgeLanguage.AM: "መከልከል፣ ድምጽ ማጥፋትና መዝገብ ይጠቀሙ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Blocking and muting can reduce contact, and saving dates helps "
                "show a pattern over time. You can do one without the other."
            ),
            ActionBridgeLanguage.AM: (
                "መከልከልና ድምጽ ማጥፋት ግንኙነትን ሊቀንሱ ይችላሉ፣ ቀኖችን ማስቀመጥ "
                "ደግሞ የጊዜ ሂደትን ለማሳየት ይረዳል። አንዱን ያለሌላው ማድረግ ይችላሉ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "Repeated unwanted contact was described, and these are the "
                "options most often relevant to it."
            ),
            ActionBridgeLanguage.AM: (
                "ተደጋጋሚ ያልተፈለገ ግንኙነት ስለተገለጸ፣ እነዚህ ብዙ ጊዜ "
                "ተገቢ የሚሆኑ አማራጮች ናቸው።"
            ),
        },
    ),
    ThreatCategory.OTHER_OR_UNCERTAIN: _Action(
        id="act-plan-next-steps",
        category=RecommendationCategory.HUMAN_SUPPORT,
        title={
            ActionBridgeLanguage.EN: "Take the next steps at your own pace",
            ActionBridgeLanguage.AM: "ቀጣይ እርምጃዎችን በራስዎ ፍጥነት ይውሰዱ",
        },
        detail={
            ActionBridgeLanguage.EN: (
                "Nothing here is required. You can choose a response pathway to "
                "review options and decide what, if anything, to do next."
            ),
            ActionBridgeLanguage.AM: (
                "እዚህ ያለው ምንም ግዴታ አይደለም። የምላሽ መንገድ መርጠው "
                "አማራጮችን መመልከትና ቀጥሎ ምን ማድረግ እንዳለብዎ መወሰን ይችላሉ።"
            ),
        },
        reason={
            ActionBridgeLanguage.EN: (
                "The situation is not clearly one category, which is normal. "
                "You decide how much to do."
            ),
            ActionBridgeLanguage.AM: (
                "ሁኔታው በአንድ ምድብ ውስጥ በግልጽ አይወድቅም፤ ይህ የተለመደ ነው። "
                "ምን ያህል ማድረግ እንዳለብዎ የእርስዎ ምርጫ ነው።"
            ),
        },
    ),
}


def _physical_actions(physical: PhysicalSafetyStatus) -> list[_Action]:
    """Return the physical-safety actions the dimension actually warrants."""
    if physical is PhysicalSafetyStatus.IMMEDIATE_DANGER:
        return [_IMMEDIATE_SAFETY]
    if physical is PhysicalSafetyStatus.POSSIBLE_CONCERN:
        return [_PHYSICAL_CAUTION]
    return []


def _to_recommended(action: _Action, language: ActionBridgeLanguage, priority: int):
    return RecommendedAction(
        id=action.id,
        title=resolve(action.title, language),
        detail=resolve(action.detail, language),
        priority=priority,
        category=action.category,
        reason=resolve(action.reason, language),
    )


def build_rule_actions(
    rule_result: RuleResult, language: ActionBridgeLanguage
) -> list[RecommendedAction]:
    """Assemble a prioritised, localised action list from the rule result.

    Physical-safety actions are included only when the physical-safety
    dimension warrants them, so a purely digital threat never produces one.
    """
    ordered: list[_Action] = []
    ordered.extend(_physical_actions(rule_result.physical_safety_status))
    category_action = _BY_CATEGORY.get(rule_result.category)
    if category_action is not None:
        ordered.append(category_action)
    ordered.extend(_GENERAL)

    seen: set[str] = set()
    actions: list[RecommendedAction] = []
    for action in ordered:
        if action.id in seen:
            continue
        seen.add(action.id)
        actions.append(_to_recommended(action, language, len(actions) + 1))
    return actions
