"""Localised text for the rule-based ActionBridge fallback.

Only English (``en``) and Amharic (``am``) are authored here. Latin-script
Amharish and other languages fall back to English text; this is a documented
limitation, not a claim of full multilingual support. The Gemini path may
produce text in the user's own language instead.
"""

from __future__ import annotations

from app.schemas.actionbridge import ActionBridgeLanguage, ThreatCategory

# A language -> text mapping. ``en`` is always present and is the fallback.
Localized = dict[ActionBridgeLanguage, str]


def resolve(text: Localized, language: ActionBridgeLanguage) -> str:
    """Return the best available text for ``language``.

    Amharic is served when requested; ``mixed``, ``other`` and any missing
    entry fall back to English.
    """
    if language is ActionBridgeLanguage.AM:
        return text.get(ActionBridgeLanguage.AM, text[ActionBridgeLanguage.EN])
    return text[ActionBridgeLanguage.EN]


DISCLAIMER: Localized = {
    ActionBridgeLanguage.EN: (
        "This is general information, not legal advice, counselling, or an "
        "emergency service. Kelela cannot guarantee any outcome and does not "
        "verify what happened. You are always free to stop and to make your "
        "own choices."
    ),
    ActionBridgeLanguage.AM: (
        "ይህ አጠቃላይ መረጃ ነው፤ የሕግ ምክር፣ የምክር አገልግሎት ወይም የአደጋ ጊዜ አገልግሎት አይደለም። "
        "ከለላ ምንም ውጤት ማረጋገጥ አይችልም፣ የተከሰተውንም አያረጋግጥም። ማቆምም ሆነ የራስዎን "
        "ምርጫ ማድረግ ሁልጊዜ የእርስዎ መብት ነው።"
    ),
}

LIMITED_GUIDANCE_NOTE: Localized = {
    ActionBridgeLanguage.EN: (
        "This is limited guidance. The full analysis service was unavailable, "
        "so Kelela used only its built-in safety rules. Treat this as a "
        "starting point, not a complete assessment."
    ),
    ActionBridgeLanguage.AM: (
        "ይህ የተወሰነ መመሪያ ነው። ሙሉ የትንተና አገልግሎቱ ስላልተገኘ ከለላ የውስጡን የደህንነት "
        "ሕጎች ብቻ ተጠቅሟል። እንደ መነሻ ነጥብ ይውሰዱት፣ እንደ ሙሉ ግምገማ አይደለም።"
    ),
}

# Short descriptions used to build rule-based explanations.
CATEGORY_EXPLANATION: dict[ThreatCategory, Localized] = {
    ThreatCategory.SEXTORTION_OR_COERCION: {
        ActionBridgeLanguage.EN: (
            "The description suggests someone is pressuring you for money, "
            "images, or another action. Demands like this often repeat, and "
            "meeting them does not reliably stop the pressure."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው አንድ ሰው ገንዘብ፣ ምስል ወይም ሌላ ነገር እንዲሰጡ እየጫነ መሆኑን ያሳያል። "
            "እንዲህ ዓይነት ጫና ብዙ ጊዜ ይደጋገማል፣ ተገዝቶም ማስቆም አይቻልም።"
        ),
    },
    ThreatCategory.THREATENED_INTIMATE_IMAGE_EXPOSURE: {
        ActionBridgeLanguage.EN: (
            "The description suggests a threat to share private or intimate "
            "images. You are not required to upload or describe any image to "
            "receive guidance."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው የግል ወይም የቅርብ ምስሎችን ለማውጣት የተሰነዘረ ማስፈራሪያ ያሳያል። "
            "መመሪያ ለማግኘት ምንም ምስል መጫን ወይም መግለጽ አያስፈልግዎትም።"
        ),
    },
    ThreatCategory.NON_CONSENSUAL_IMAGE_SHARING: {
        ActionBridgeLanguage.EN: (
            "The description suggests private content has already been shared "
            "without your agreement. Preserving records and reviewing platform "
            "options may become more relevant."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው የግል ይዘት ያለፈቃድዎ አስቀድሞ መካፈሉን ያሳያል። መዝገብ ማስቀመጥና "
            "የመስመር ላይ አማራጮችን መመልከት ጠቃሚ ሊሆን ይችላል።"
        ),
    },
    ThreatCategory.DOXXING_OR_PRIVATE_INFORMATION_EXPOSURE: {
        ActionBridgeLanguage.EN: (
            "The description suggests personal details have been shared beyond "
            "the audience you intended, or that someone is threatening to."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው የግል ዝርዝሮች ካሰቡት በላይ መስፋፋታቸውን፣ ወይም አንድ ሰው በዚህ "
            "እያስፈራራ መሆኑን ያሳያል።"
        ),
    },
    ThreatCategory.IMPERSONATION: {
        ActionBridgeLanguage.EN: (
            "Someone appears to be presenting themselves as you. This can "
            "affect how other people reach and trust you."
        ),
        ActionBridgeLanguage.AM: (
            "አንድ ሰው ራሱን እንደ እርስዎ አድርጎ እያቀረበ ይመስላል። ይህ ሌሎች እንዴት "
            "እንደሚያገኙዎትና እንደሚያምኑዎት ሊያጠቃ ይችላል።"
        ),
    },
    ThreatCategory.ONLINE_HARASSMENT: {
        ActionBridgeLanguage.EN: (
            "The description suggests repeated, unwanted contact or abusive "
            "messages. Repetition over time is often what makes this pattern "
            "harmful."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው ተደጋጋሚ፣ ያልተፈለገ ግንኙነት ወይም አስከፊ መልዕክቶችን ያሳያል። "
            "በጊዜ ሂደት መደጋገሙ ጉዳቱን የሚያባብሰው ነው።"
        ),
    },
    ThreatCategory.STALKING_OR_TRACKING: {
        ActionBridgeLanguage.EN: (
            "The description suggests someone is monitoring, following, or "
            "tracking you online or in person."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው አንድ ሰው በመስመር ላይ ወይም በአካል እየተከታተለዎት መሆኑን ያሳያል።"
        ),
    },
    ThreatCategory.ACCOUNT_COMPROMISE: {
        ActionBridgeLanguage.EN: (
            "The description suggests an account may have been accessed by "
            "someone else. Regaining access and protecting related accounts "
            "comes first."
        ),
        ActionBridgeLanguage.AM: (
            "ገለጻው አንድ መለያ በሌላ ሰው ሊደረስበት መሆኑን ያሳያል። በመጀመሪያ "
            "መለያውን መመለስና ተያያዥ መለያዎችን መጠበቅ ይመረጣል።"
        ),
    },
    ThreatCategory.OTHER_OR_UNCERTAIN: {
        ActionBridgeLanguage.EN: (
            "Kelela could not confidently place this in one category, which is "
            "completely normal. The guidance below still applies."
        ),
        ActionBridgeLanguage.AM: (
            "ከለላ ይህን በአንድ ምድብ ውስጥ በእርግጠኝነት ማስቀመጥ አልቻለም፤ ይህ ፈጽሞ የተለመደ ነው። "
            "ከታች ያለው መመሪያ አሁንም ይተገበራል።"
        ),
    },
}
