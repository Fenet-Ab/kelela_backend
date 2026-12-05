"""Rule-based warning-indicator engine for ActionBridge.

This engine is deliberately transparent and language-aware. It looks for
signals in English, Amharic (Ethiopic script), and a limited set of
Latin-script Amharish spellings, and combines them with the optional structured
context. It is never the sole basis for a classification on its own: the
orchestration service combines it with the AI analysis and keeps the safer of
the two.

Design notes
------------
- Risk is tracked on four independent dimensions (digital severity, physical
  safety, coercion, response urgency). Signals contribute to the dimensions
  that are actually relevant to them.
- Only explicit, relevant signals can raise the physical-safety dimension. A
  financial demand, an image threat, repeated messages, a threat to contact
  family, or multiple fake accounts never raise it.
- Safety signals (immediate danger, physical threat) never contribute to the
  category vote; they only affect the physical-safety dimension.
- When nothing matches, the category is ``other_or_uncertain`` and the digital
  severity is ``uncertain``; Kelela does not guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.schemas.actionbridge import (
    ActionBridgeContext,
    ActionBridgeLanguage,
    CoercionStatus,
    DigitalAbuseSeverity,
    PhysicalSafetyStatus,
    ResponseUrgency,
    RiskLevel,
    ThreatCategory,
    WarningIndicator,
)
from app.services.actionbridge.localization import Localized, resolve

# Ranking used for "take the more cautious of two values".
# ``uncertain`` ranks below the concrete levels so explicit information wins.
DIGITAL_RANK: dict[DigitalAbuseSeverity, int] = {
    DigitalAbuseSeverity.UNCERTAIN: 0,
    DigitalAbuseSeverity.LOW: 1,
    DigitalAbuseSeverity.MODERATE: 2,
    DigitalAbuseSeverity.HIGH: 3,
}

PHYSICAL_RANK: dict[PhysicalSafetyStatus, int] = {
    PhysicalSafetyStatus.NO_INDICATION: 0,
    PhysicalSafetyStatus.UNCERTAIN: 1,
    PhysicalSafetyStatus.POSSIBLE_CONCERN: 2,
    PhysicalSafetyStatus.IMMEDIATE_DANGER: 3,
}

COERCION_RANK: dict[CoercionStatus, int] = {
    CoercionStatus.NONE_DETECTED: 0,
    CoercionStatus.UNCERTAIN: 1,
    CoercionStatus.POSSIBLE_COERCION: 2,
    CoercionStatus.ACTIVE_COERCION: 3,
}

# Ranking used for warning-indicator severity (display only).
RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.UNCERTAIN: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MODERATE: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.URGENT: 4,
}

# Tie-break order when two categories score equally.
CATEGORY_ORDER: tuple[ThreatCategory, ...] = (
    ThreatCategory.SEXTORTION_OR_COERCION,
    ThreatCategory.THREATENED_INTIMATE_IMAGE_EXPOSURE,
    ThreatCategory.NON_CONSENSUAL_IMAGE_SHARING,
    ThreatCategory.DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE,
    ThreatCategory.IMPERSONATION,
    ThreatCategory.ACCOUNT_COMPROMISE,
    ThreatCategory.STALKING_OR_TRACKING,
    ThreatCategory.ONLINE_HARASSMENT,
    ThreatCategory.OTHER_OR_UNCERTAIN,
)


@dataclass(frozen=True)
class Signal:
    id: str
    severity: RiskLevel
    labels: Localized
    details: Localized
    category: ThreatCategory | None = None  # None => not a category hint
    digital_severity: DigitalAbuseSeverity = DigitalAbuseSeverity.UNCERTAIN
    physical: PhysicalSafetyStatus = PhysicalSafetyStatus.NO_INDICATION
    coercion: CoercionStatus = CoercionStatus.NONE_DETECTED
    keywords: tuple[str, ...] = field(default_factory=tuple)
    context_flag: str | None = None


@dataclass(frozen=True)
class RuleResult:
    category: ThreatCategory
    digital_abuse_severity: DigitalAbuseSeverity
    physical_safety_status: PhysicalSafetyStatus
    coercion_status: CoercionStatus
    response_urgency: ResponseUrgency
    human_support_recommended: bool
    indicators: list[WarningIndicator]
    risk_reasons: list[str]
    matched_signal_ids: frozenset[str]


# --------------------------------------------------------------------------- #
# Signal catalogue                                                            #
# --------------------------------------------------------------------------- #
SIGNALS: tuple[Signal, ...] = (
    # --- Safety signals (do not vote on category) -------------------------- #
    Signal(
        id="sig-immediate-danger",
        severity=RiskLevel.URGENT,
        category=None,
        physical=PhysicalSafetyStatus.IMMEDIATE_DANGER,
        context_flag="immediate_danger",
        keywords=(
            "right now",
            "coming to my house",
            "coming to my home",
            "come to my house",
            "come to my home",
            "waiting outside",
            "outside my house",
            "outside my home",
            "on my way to hurt",
            "on my way to kill",
            "will kill me",
            "coming to get me",
            "coming to hurt me",
            "here right now",
            "አሁን ደርሶ",
            "ወዲያውኑ",
            "አሁን ይመጣል",
        ),
        labels={
            ActionBridgeLanguage.EN: "An immediate danger may be present",
            ActionBridgeLanguage.AM: "ወዲያውኑ አደጋ ሊኖር ይችላል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Your physical safety comes first. If you are in danger now, "
                "contact local emergency services or a trusted person who can "
                "be with you."
            ),
            ActionBridgeLanguage.AM: (
                "የአካል ደህንነትዎ ቀዳሚ ነው። አሁን አደጋ ላይ ካሉ፣ የአካባቢውን የአደጋ ጊዜ "
                "አገልግሎት ወይም አብሮዎት ሊሆን የሚችል የሚተማመኑበትን ሰው ያግኙ።"
            ),
        },
    ),
    Signal(
        id="sig-physical-threat",
        severity=RiskLevel.HIGH,
        category=None,
        physical=PhysicalSafetyStatus.POSSIBLE_CONCERN,
        context_flag="threatened_physical_harm",
        keywords=(
            "kill you",
            "kill me",
            "hurt you",
            "hurt me",
            "physically hurt",
            "beat you",
            "beat me",
            "attack you",
            "attack me",
            "rape",
            "assault",
            "threatened to hurt",
            "threaten to hurt",
            "ይገድለኛል",
            "እገድልሃለሁ",
            "ይመታኛል",
            "ያጠቃኛል",
            "ያስገድደኛል",
        ),
        labels={
            ActionBridgeLanguage.EN: "A threat of physical harm was described",
            ActionBridgeLanguage.AM: "የአካል ጉዳት ማስፈራሪያ ተገልጿል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "A threat of physical harm is a reason to prioritise your "
                "safety and to consider telling someone you trust, or "
                "contacting local emergency assistance."
            ),
            ActionBridgeLanguage.AM: (
                "የአካል ጉዳት ማስፈራሪያ ደህንነትዎን ቀዳሚ ማድረግና የሚተማመኑበትን ሰው "
                "መንገር ወይም የአካባቢውን የአደጋ ጊዜ እርዳታ ማግኘት የሚያስፈልግበት ጉዳይ ነው።"
            ),
        },
    ),
    # --- Category signals -------------------------------------------------- #
    Signal(
        id="sig-demand",
        severity=RiskLevel.HIGH,
        category=ThreatCategory.SEXTORTION_OR_COERCION,
        digital_severity=DigitalAbuseSeverity.HIGH,
        coercion=CoercionStatus.ACTIVE_COERCION,
        context_flag="demands_made",
        keywords=(
            "send money",
            "send them money",
            "send me money",
            "send him money",
            "send her money",
            "pay me",
            "blackmail",
            "extort",
            "demanded money",
            "give me money",
            "ገንዘብ ላክ",
            "ገንዘብ ስጠኝ",
            "ብር ስጠኝ",
            "ክፈል",
            "ጫና",
        ),
        labels={
            ActionBridgeLanguage.EN: "A demand for money, images, or action",
            ActionBridgeLanguage.AM: "የገንዘብ፣ የምስል ወይም የተግባር ጥያቄ",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Demands often repeat and can grow. Meeting them does not "
                "reliably stop the pressure."
            ),
            ActionBridgeLanguage.AM: (
                "እንደዚህ ዓይነት ጥያቄዎች ብዙ ጊዜ ይደጋገማሉ፣ ሊያድጉም ይችላሉ። "
                "ተገዝቶ ጫናውን ማስቆም አይቻልም።"
            ),
        },
    ),
    Signal(
        id="sig-threatened-image-exposure",
        severity=RiskLevel.HIGH,
        category=ThreatCategory.THREATENED_INTIMATE_IMAGE_EXPOSURE,
        digital_severity=DigitalAbuseSeverity.HIGH,
        coercion=CoercionStatus.POSSIBLE_COERCION,
        keywords=(
            "share my photos",
            "post my pictures",
            "send my photos",
            "leak my",
            "expose me",
            "share my images",
            "my private photos",
            "private picture of me",
            "private photo of me",
            "my nudes",
            "intimate images",
            "my intimate",
            "ፎቶዬን",
            "ምስሌን",
            "አወጣለሁ",
            "አሳያለሁ",
            "አሳይሻለሁ",
            "ለቤተሰቤ እልካለሁ",
        ),
        labels={
            ActionBridgeLanguage.EN: "A threat to share private images",
            ActionBridgeLanguage.AM: "የግል ምስል ለማጋራት ማስፈራሪያ",
        },
        details={
            ActionBridgeLanguage.EN: (
                "This is often used as leverage. You do not need to provide "
                "any image for Kelela to suggest next steps."
            ),
            ActionBridgeLanguage.AM: (
                "ይህ ብዙ ጊዜ እንደ ጫና ይጠቀሙበታል። ከለላ ቀጣይ እርምጃዎችን "
                "ለመጠቆም ምንም ምስል ማቅረብ አያስፈልግዎትም።"
            ),
        },
    ),
    Signal(
        id="sig-content-shared",
        severity=RiskLevel.HIGH,
        category=ThreatCategory.NON_CONSENSUAL_IMAGE_SHARING,
        digital_severity=DigitalAbuseSeverity.HIGH,
        context_flag="content_already_shared",
        keywords=(
            "already posted",
            "already shared",
            "already uploaded",
            "leaked my",
            "posted my photos",
            "shared my photos",
            "sent my photos to",
            "አስቀድሞ",
            "አስቀድመው",
            "አውጥቷል",
            "አሳይቷል",
            "ተካፍሏል",
        ),
        labels={
            ActionBridgeLanguage.EN: (
                "Private content appears to have been shared already"
            ),
            ActionBridgeLanguage.AM: "የግል ይዘት አስቀድሞ የተካፈለ ይመስላል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Preserving copies and reviewing platform reporting options "
                "may help. You decide whether to do either."
            ),
            ActionBridgeLanguage.AM: (
                "ቅጂ ማስቀመጥና የመስመር ላይ ሪፖርት አማራጮችን መመልከት ሊረዳ ይችላል። "
                "ሁለቱንም ማድረግ አለማድረግ የእርስዎ ምርጫ ነው።"
            ),
        },
    ),
    Signal(
        id="sig-doxxing",
        severity=RiskLevel.MODERATE,
        category=ThreatCategory.DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE,
        digital_severity=DigitalAbuseSeverity.MODERATE,
        keywords=(
            "my address",
            "where i live",
            "my phone number",
            "my workplace",
            "my real name",
            "post my address",
            "found my",
            "my family's address",
            "አድራሻዬን",
            "የምኖርበትን",
            "ስልክ ቁጥሬን",
            "የሥራ ቦታዬን",
            "የቤተሰቤን",
        ),
        labels={
            ActionBridgeLanguage.EN: "Personal details may have been exposed",
            ActionBridgeLanguage.AM: "የግል ዝርዝሮች የተጋለጡ ሊሆን ይችላል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Exposure of your address, location, or contact details can "
                "raise the risk of offline harm."
            ),
            ActionBridgeLanguage.AM: (
                "አድራሻዎ፣ ቦታዎ ወይም የመገኛ መረጃዎ መጋለጥ ከመስመር ውጭ ጉዳት "
                "ሊያስከትል ይችላል።"
            ),
        },
    ),
    Signal(
        id="sig-impersonation",
        severity=RiskLevel.MODERATE,
        category=ThreatCategory.IMPERSONATION,
        digital_severity=DigitalAbuseSeverity.MODERATE,
        keywords=(
            "fake account",
            "fake profile",
            "fake page",
            "pretending to be me",
            "using my photos",
            "using my name",
            "impersonating",
            "wushet",
            "yewushet",
            "የውሸት አካውንት",
            "የውሸት ገጽ",
            "ስሜን ተጠቅሞ",
            "ስሜን እየተጠቀመ",
            "ፎቶዬን እየተጠቀመ",
        ),
        labels={
            ActionBridgeLanguage.EN: "Signs of impersonation",
            ActionBridgeLanguage.AM: "የማንነት ማስመሰል ምልክቶች",
        },
        details={
            ActionBridgeLanguage.EN: (
                "A fake account in your name can affect how other people reach "
                "and trust you."
            ),
            ActionBridgeLanguage.AM: (
                "በስምዎ የተፈጠረ የውሸት አካውንት ሌሎች እንዴት እንደሚያገኙዎትና "
                "እንደሚያምኑዎት ሊያጠቃ ይችላል።"
            ),
        },
    ),
    Signal(
        id="sig-account-compromise",
        severity=RiskLevel.MODERATE,
        category=ThreatCategory.ACCOUNT_COMPROMISE,
        digital_severity=DigitalAbuseSeverity.MODERATE,
        keywords=(
            "hacked",
            "logged into my account",
            "changed my password",
            "changed my recovery",
            "changed the recovery",
            "locked me out",
            "someone accessed",
            "stole my account",
            "my account was taken",
            "compromised my",
            "አካውንቴ",
            "ተጠልፏል",
            "ተሰርቋል",
            "የይለፍ ቃሌን ቀይሯል",
            "ተጠለፈ",
        ),
        labels={
            ActionBridgeLanguage.EN: "Possible account compromise",
            ActionBridgeLanguage.AM: "የመለያ ጥሰት ሊሆን ይችላል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "If someone else has access, regaining control of the account "
                "and protecting your email address comes first."
            ),
            ActionBridgeLanguage.AM: (
                "ሌላ ሰው መዳረሻ ካለው በመጀመሪያ መለያውን መመለስና የኢሜይል "
                "አድራሻዎን መጠበቅ ይመረጣል።"
            ),
        },
    ),
    Signal(
        id="sig-stalking",
        severity=RiskLevel.MODERATE,
        category=ThreatCategory.STALKING_OR_TRACKING,
        digital_severity=DigitalAbuseSeverity.MODERATE,
        keywords=(
            "following me",
            "knows where i am",
            "tracking me",
            "tracked me",
            "monitoring me",
            "spying on me",
            "stalker",
            "shows up where",
            "ይከታተለኛል",
            "እየከታተለኝ",
            "የማለሁበትን ያውቃል",
            "በስልኬ እየተከታተለ",
        ),
        labels={
            ActionBridgeLanguage.EN: "Possible stalking or monitoring",
            ActionBridgeLanguage.AM: "መከታተል ወይም ክትትል ሊሆን ይችላል",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Monitoring or following behaviour can escalate, and it can "
                "affect both online and physical safety."
            ),
            ActionBridgeLanguage.AM: (
                "የመከታተል ባህሪ ሊያባብስ ይችላል፣ በመስመር ላይም ሆነ በአካል "
                "ደህንነትን ሊያጠቃ ይችላል።"
            ),
        },
    ),
    Signal(
        id="sig-harassment",
        severity=RiskLevel.MODERATE,
        category=ThreatCategory.ONLINE_HARASSMENT,
        digital_severity=DigitalAbuseSeverity.MODERATE,
        keywords=(
            "keeps messaging",
            "keeps contacting",
            "won't stop",
            "wont stop",
            "harassing",
            "harassment",
            "insults",
            "abusive messages",
            "threatening messages",
            "sending me messages",
            "new accounts",
            "different accounts",
            "keeps calling",
            "በየቀኑ",
            "ያለማቋረጥ",
            "አዘወትሮ",
            "ያስጨንቀኛል",
            "ስድብ",
            "ይሰድበኛል",
            "መልዕክት እየላከ",
        ),
        labels={
            ActionBridgeLanguage.EN: "A pattern of repeated unwanted contact",
            ActionBridgeLanguage.AM: "የተደጋገመ ያልተፈለገ ግንኙነት",
        },
        details={
            ActionBridgeLanguage.EN: (
                "Repeated contact over time is a common feature of "
                "harassment. Recording dates can help show the pattern."
            ),
            ActionBridgeLanguage.AM: (
                "በጊዜ ሂደት የሚደጋገም ግንኙነት የትንኮሳ የተለመደ ገጽታ ነው። "
                "ቀኖችን መመዝገብ ሁኔታውን ለማሳየት ይረዳል።"
            ),
        },
    ),
)


def _matches(signal: Signal, text: str, context: ActionBridgeContext | None) -> bool:
    if signal.context_flag and context is not None:
        if getattr(context, signal.context_flag, None) is True:
            return True
    return any(keyword in text for keyword in signal.keywords)


def _max_physical(signals: list[Signal]) -> PhysicalSafetyStatus:
    best = PhysicalSafetyStatus.NO_INDICATION
    for signal in signals:
        if PHYSICAL_RANK[signal.physical] > PHYSICAL_RANK[best]:
            best = signal.physical
    return best


def derive_response_urgency(
    *,
    physical: PhysicalSafetyStatus,
    digital: DigitalAbuseSeverity,
    coercion: CoercionStatus,
) -> ResponseUrgency:
    """Map the dimensions to a response urgency.

    ``URGENT`` is reserved for a supported physical-safety indication so that a
    serious digital threat never implies an emergency.
    """
    if physical is PhysicalSafetyStatus.IMMEDIATE_DANGER:
        return ResponseUrgency.URGENT
    if physical is PhysicalSafetyStatus.POSSIBLE_CONCERN:
        return ResponseUrgency.PROMPT
    if coercion is CoercionStatus.ACTIVE_COERCION:
        return ResponseUrgency.PROMPT
    if digital in (DigitalAbuseSeverity.HIGH, DigitalAbuseSeverity.MODERATE):
        return ResponseUrgency.PROMPT
    return ResponseUrgency.ROUTINE


def evaluate_rules(
    description: str,
    *,
    language: ActionBridgeLanguage,
    context: ActionBridgeContext | None = None,
) -> RuleResult:
    """Evaluate the rule engine and return a cautious, localised result."""
    haystack = description.lower()
    matched = [
        signal for signal in SIGNALS if _matches(signal, haystack, context)
    ]

    # --- Category: weighted vote across category signals only -------------- #
    scores: dict[ThreatCategory, int] = {}
    max_rank: dict[ThreatCategory, int] = {}
    for signal in matched:
        if signal.category is None:
            continue
        rank = DIGITAL_RANK[signal.digital_severity]
        scores[signal.category] = scores.get(signal.category, 0) + rank
        max_rank[signal.category] = max(max_rank.get(signal.category, 0), rank)

    if scores:
        category = max(
            CATEGORY_ORDER,
            key=lambda candidate: (
                scores.get(candidate, 0),
                max_rank.get(candidate, 0),
            ),
        )
    else:
        category = ThreatCategory.OTHER_OR_UNCERTAIN

    # --- Digital abuse severity ------------------------------------------- #
    digital = DigitalAbuseSeverity.UNCERTAIN
    for signal in matched:
        if signal.digital_severity is DigitalAbuseSeverity.UNCERTAIN:
            continue
        if DIGITAL_RANK[signal.digital_severity] > DIGITAL_RANK[digital]:
            digital = signal.digital_severity

    # --- Physical safety --------------------------------------------------- #
    physical = _max_physical(matched)

    # --- Coercion ---------------------------------------------------------- #
    coercion = CoercionStatus.NONE_DETECTED
    for signal in matched:
        if signal.coercion is CoercionStatus.NONE_DETECTED:
            continue
        if COERCION_RANK[signal.coercion] > COERCION_RANK[coercion]:
            coercion = signal.coercion

    urgency = derive_response_urgency(
        physical=physical, digital=digital, coercion=coercion
    )

    indicators = [
        WarningIndicator(
            id=signal.id,
            label=resolve(signal.labels, language),
            detail=resolve(signal.details, language),
            severity=signal.severity,
        )
        for signal in matched
    ]
    risk_reasons = [resolve(signal.labels, language) for signal in matched]

    human_support_recommended = (
        physical
        in (PhysicalSafetyStatus.IMMEDIATE_DANGER, PhysicalSafetyStatus.POSSIBLE_CONCERN)
        or digital is DigitalAbuseSeverity.HIGH
        or coercion is CoercionStatus.ACTIVE_COERCION
    )

    return RuleResult(
        category=category,
        digital_abuse_severity=digital,
        physical_safety_status=physical,
        coercion_status=coercion,
        response_urgency=urgency,
        human_support_recommended=human_support_recommended,
        indicators=indicators,
        risk_reasons=risk_reasons,
        matched_signal_ids=frozenset(signal.id for signal in matched),
    )
