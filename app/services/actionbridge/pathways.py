"""Response pathways for ActionBridge (Phase 3.1, Part C).

A pathway is a larger route a person can choose *after* reading the assessment.
Pathways are offered, never imposed, and they are deliberately modular: each one
is a plain data template that describes what it is for and which situations it
fits, so a future case or reporting service can be wired in behind an existing
pathway id without rewriting the analysis engine.

What Kelela must never claim here
---------------------------------
- that it can change account settings, delete posts from arbitrary groups or
  channels, or guarantee that anything is removed;
- that a named organisation, helpline, number, or service exists;
- that anything is confidential or available unless that can be verified.

Nothing in this module is persisted.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas.actionbridge import (
    ActionBridgeLanguage,
    CoercionStatus,
    DigitalAbuseSeverity,
    PathwayId,
    PhysicalSafetyStatus,
    ResponsePathway,
    ThreatCategory,
)
from app.services.actionbridge.localization import Localized, resolve


@dataclass(frozen=True)
class _PathwayTemplate:
    id: PathwayId
    title: Localized
    description: Localized
    why_it_may_help: Localized
    next_steps: dict[ActionBridgeLanguage, list[str]]
    # Empty => the pathway is relevant to every situation.
    relevant_categories: tuple[ThreatCategory, ...] = ()


# Categories where reviewing a platform's reporting route is genuinely relevant.
_REPORTABLE_CATEGORIES: tuple[ThreatCategory, ...] = (
    ThreatCategory.SEXTORTION_OR_COERCION,
    ThreatCategory.THREATENED_INTIMATE_IMAGE_EXPOSURE,
    ThreatCategory.NON_CONSENSUAL_IMAGE_SHARING,
    ThreatCategory.DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE,
    ThreatCategory.IMPERSONATION,
    ThreatCategory.ONLINE_HARASSMENT,
)


_PATHWAYS: tuple[_PathwayTemplate, ...] = (
    _PathwayTemplate(
        id=PathwayId.PROTECT_ACCOUNTS,
        title={
            ActionBridgeLanguage.EN: "Protect my accounts",
            ActionBridgeLanguage.AM: "መለያዎቼን እጠብቅ",
        },
        description={
            ActionBridgeLanguage.EN: (
                "Review the security of the accounts involved and reduce who "
                "can reach you."
            ),
            ActionBridgeLanguage.AM: (
                "የተሳተፉትን መለያዎች ደህንነት ይመልከቱ፣ እርስዎን ማግኘት "
                "የሚችሉትንም ይቀንሱ።"
            ),
        },
        why_it_may_help={
            ActionBridgeLanguage.EN: (
                "When someone has or had access, or is using your identity, "
                "locking down your accounts can limit further harm. Kelela "
                "guides you through it; it cannot change your settings for you."
            ),
            ActionBridgeLanguage.AM: (
                "አንድ ሰው መዳረሻ ሲኖረው ወይም ማንነትዎን ሲጠቀም፣ መለያዎችዎን "
                "ማጠንከር ተጨማሪ ጉዳትን ይገድባል። ከለላ መመሪያ ይሰጣል፤ "
                "ቅንብሮችዎን ግን ለእርስዎ አይቀይርም።"
            ),
        },
        next_steps={
            ActionBridgeLanguage.EN: [
                "Start with the email address you use to recover your other accounts.",
                "Change passwords and turn on two-step verification where it is offered.",
                "Review devices, sessions, and connected apps you do not recognise.",
                "Adjust who can see your location, contact details, and personal information.",
            ],
            ActionBridgeLanguage.AM: [
                "ሌሎች መለያዎችዎን ለመመለስ ከሚጠቀሙበት ኢሜይል ይጀምሩ።",
                "የይለፍ ቃሎችን ይቀይሩ፣ የሚቀርበውን የሁለት-ደረጃ ማረጋገጫ ያብሩ።",
                "የማያውቋቸውን መሣሪያዎች፣ ክፍለ ጊዜዎችና የተገናኙ መተግበሪያዎችን ይመልከቱ።",
                "ቦታዎን፣ የመገኛ ዝርዝርዎንና የግል መረጃዎን ማን ማየት እንደሚችል ያስተካክሉ።",
            ],
        },
    ),
    _PathwayTemplate(
        id=PathwayId.ORGANIZE_INCIDENT,
        title={
            ActionBridgeLanguage.EN: "Organize what happened",
            ActionBridgeLanguage.AM: "የተከሰተውን ማደራጀት",
        },
        description={
            ActionBridgeLanguage.EN: (
                "Put what you have into a private record you control, entirely "
                "at your own pace."
            ),
            ActionBridgeLanguage.AM: (
                "ያለዎትን በራስዎ ቁጥጥር ስር ባለ የግል መዝገብ ያደራጁ — "
                "በራስዎ ፍጥነት።"
            ),
        },
        why_it_may_help={
            ActionBridgeLanguage.EN: (
                "A clear record can make it easier to think, and can help later "
                "if you decide to report or seek support. Kelela never creates "
                "or saves a record for you automatically."
            ),
            ActionBridgeLanguage.AM: (
                "ግልጽ መዝገብ ማሰብን ያመቻቻል፣ በኋላ ለማሳወቅ ወይም ድጋፍ "
                "ለመጠየቅ ከወሰኑም ይረዳል። ከለላ ለእርስዎ መዝገብ ፈጥሮ "
                "አያስቀምጥም።"
            ),
        },
        next_steps={
            ActionBridgeLanguage.EN: [
                "Write down what happened in your own words, in as much detail as you want.",
                "Add dates, account names, and screenshots if you have them and it is safe to keep them.",
                "Nothing is stored unless you choose to save it. You can also keep notes outside Kelela.",
            ],
            ActionBridgeLanguage.AM: [
                "የተከሰተውን በራስዎ ቃላት፣ በፈለጉት ዝርዝር ይጻፉ።",
                "ቀኖችን፣ የአካውንት ስሞችንና ስክሪንሾቶችን ካሉዎትና "
                "ማስቀመጥ ደህንነቱ የተጠበቀ ከሆነ ያክሉ።",
                "እርስዎ ካላስቀመጡት በስተቀር ምንም አይቀመጥም። "
                "ከከለላ ውጭም ማስታወሻ ማድረግ ይችላሉ።",
            ],
        },
    ),
    _PathwayTemplate(
        id=PathwayId.FIND_SUPPORT,
        title={
            ActionBridgeLanguage.EN: "Find support",
            ActionBridgeLanguage.AM: "ድጋፍ ማግኘት",
        },
        description={
            ActionBridgeLanguage.EN: (
                "Look at support options you could contact, in your own time."
            ),
            ActionBridgeLanguage.AM: (
                "ሊያገኙዋቸው የሚችሉ የድጋፍ አማራጮችን በራስዎ ጊዜ "
                "ይመልከቱ።"
            ),
        },
        why_it_may_help={
            ActionBridgeLanguage.EN: (
                "Talking to someone can reduce isolation. The entries Kelela "
                "shows are samples for this build; check any details yourself "
                "before relying on them."
            ),
            ActionBridgeLanguage.AM: (
                "ከአንድ ሰው ጋር መነጋገር ብቸኝነትን ይቀንሳል። ከለላ "
                "የሚያሳያቸው ግቤቶች ለዚህ ግንባታ ናሙና ናቸው፤ "
                "ከመተማመንዎ በፊት ዝርዝሮቹን ራስዎ ያረጋግጡ።"
            ),
        },
        next_steps={
            ActionBridgeLanguage.EN: [
                "Open the Support Network area to see what is listed.",
                "Treat the entries as examples only — verify names, numbers, and hours yourself.",
                "Opening this area does not contact anyone; you decide if and when to reach out.",
            ],
            ActionBridgeLanguage.AM: [
                "የድጋፍ አውታረ መረብ ክፍልን ከፍተው የተዘረዘረውን ይመልከቱ።",
                "ግቤቶቹን እንደ ምሳሌ ብቻ ይውሰዱ — ስሞችን፣ ቁጥሮችንና "
                "ሰዓቶችን ራስዎ ያረጋግጡ።",
                "ይህን ክፍል መክፈት ማንንም አያነጋግርም፤ መቼ መገናኘት "
                "እንዳለብዎ የእርስዎ ምርጫ ነው።",
            ],
        },
    ),
    _PathwayTemplate(
        id=PathwayId.REPORT_CONTENT,
        title={
            ActionBridgeLanguage.EN: "Report abusive content",
            ActionBridgeLanguage.AM: "አስከፊ ይዘት ማሳወቅ",
        },
        description={
            ActionBridgeLanguage.EN: (
                "Review the reporting and removal options a platform offers for "
                "abusive content."
            ),
            ActionBridgeLanguage.AM: (
                "አንድ ገጽ ለአስከፊ ይዘት የሚያቀርበውን የማሳወቅና "
                "የማስወገድ አማራጮች ይመልከቱ።"
            ),
        },
        why_it_may_help={
            ActionBridgeLanguage.EN: (
                "Platforms have their own reporting routes. Kelela cannot delete "
                "posts from groups or channels and cannot guarantee that "
                "anything will be removed."
            ),
            ActionBridgeLanguage.AM: (
                "ገጾች የራሳቸውን የማሳወቅ መንገድ አላቸው። ከለላ ከቡድኖች ወይም "
                "ከሰርጦች ልጥፎችን ማጥፋት አይችልም፣ ማንኛውም ነገር "
                "እንደሚወገድም ማረጋገጥ አይችልም።"
            ),
        },
        next_steps={
            ActionBridgeLanguage.EN: [
                "Check which platform the content is on and what it offers for threats, harassment, or impersonation.",
                "Report and block are separate choices; you can do either without the other.",
                "Keep a copy of what you reported if it is safe to do so.",
            ],
            ActionBridgeLanguage.AM: [
                "ይዘቱ በየትኛው ገጽ ላይ እንደሆነና ለማስፈራሪያ፣ ለትንኮሳ "
                "ወይም ለማንነት ማስመሰል ምን እንደሚያቀርብ ይመልከቱ።",
                "ማሳወቅና መከልከል የተለያዩ ምርጫዎች ናቸው፤ አንዱን ያለሌላው "
                "ማድረግ ይችላሉ።",
                "ደህንነቱ የተጠበቀ ከሆነ ያሳወቁበትን ቅጂ ያስቀምጡ።",
            ],
        },
        relevant_categories=_REPORTABLE_CATEGORIES,
    ),
    _PathwayTemplate(
        id=PathwayId.NOT_READY,
        title={
            ActionBridgeLanguage.EN: "I am not ready to act",
            ActionBridgeLanguage.AM: "አሁን ለመስራት ዝግጁ አይደለሁም",
        },
        description={
            ActionBridgeLanguage.EN: (
                "Stop here, keep the guidance for later, and do nothing if you "
                "do not want to."
            ),
            ActionBridgeLanguage.AM: (
                "እዚህ ያቁሙ፣ መመሪያውን ለበኋላ ያስቀምጡ፣ ካልፈለጉም ምንም "
                "አታድርጉ።"
            ),
        },
        why_it_may_help={
            ActionBridgeLanguage.EN: (
                "You are in control. Nothing needs to be decided now, and "
                "nothing has been saved or sent to anyone."
            ),
            ActionBridgeLanguage.AM: (
                "ቁጥጥሩ በእርስዎ እጅ ነው። አሁን ምንም መወሰን አያስፈልግም፣ ምንም "
                "አልተቀመጠም ለማንምም አልተላከም።"
            ),
        },
        next_steps={
            ActionBridgeLanguage.EN: [
                "Return to the dashboard whenever you are ready.",
                "You can come back and review this without saving anything.",
                "No one is contacted, and you do not have to do any of this.",
            ],
            ActionBridgeLanguage.AM: [
                "ዝግጁ ሲሆኑ ወደ ዳሽቦርድ ይመለሱ።",
                "ምንም ሳያስቀምጡ ተመልሰው ይህን ማየት ይችላሉ።",
                "ማንም አይነጋገርም፣ ይህንም ማድረግ ግዴታዎ አይደለም።",
            ],
        },
    ),
)


def _steps_for(
    template: _PathwayTemplate, language: ActionBridgeLanguage
) -> list[str]:
    english = template.next_steps[ActionBridgeLanguage.EN]
    if language is ActionBridgeLanguage.AM:
        return list(template.next_steps.get(ActionBridgeLanguage.AM, english))
    return list(english)


def _is_available(
    template: _PathwayTemplate, *, category: ThreatCategory
) -> bool:
    """Whether the pathway is relevant to the detected situation.

    Pathways with no category restriction are always available. The reporting
    pathway is only marked available when reviewing a platform's reporting
    route is genuinely on-topic. Every pathway stays openable in the interface;
    ``available`` only signals relevance.
    """
    if not template.relevant_categories:
        return True
    return category in template.relevant_categories


def build_pathways(
    *,
    category: ThreatCategory,
    digital: DigitalAbuseSeverity,
    physical: PhysicalSafetyStatus,
    coercion: CoercionStatus,
    language: ActionBridgeLanguage,
) -> list[ResponsePathway]:
    """Return the five response pathways, localised and relevance-marked.

    ``digital``, ``physical`` and ``coercion`` are accepted so future pathway
    logic can depend on the other dimensions without changing this signature.
    They are unused today: relevance is driven by the category and every
    pathway remains available.
    """
    del digital, physical, coercion  # reserved for future relevance logic
    return [
        ResponsePathway(
            id=template.id,
            title=resolve(template.title, language),
            description=resolve(template.description, language),
            why_it_may_help=resolve(template.why_it_may_help, language),
            next_steps=_steps_for(template, language),
            relevant_categories=list(template.relevant_categories),
            available=_is_available(template, category=category),
        )
        for template in _PATHWAYS
    ]
