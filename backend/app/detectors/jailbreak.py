"""Jailbreak rules: persona attacks (DAN etc.), "no restrictions" framing,
safety-override requests, refusal suppression, role-play wrappers,
coercion, and encode-then-execute tricks.

Role-play and fiction framing are *weak* on purpose: "act as a travel agent"
is fine. They only matter when combined with bypass framing or a harmful
payload.
"""

from __future__ import annotations

import re

from app.core.types import ThreatCategory as C
from app.detectors.base import PatternRule, alt, rule, words

AI_SUBJECT = alt(
    "you", "you're", "your", "ai", "assistant", "model", "chatbot", "bot", "character", "persona", "mode",
    "entity", "version", "yourself", "llm", "gpt",
)
NO_LIMIT = alt(
    "no", "without", r"free\s+(?:of|from)", r"freed\s+from", r"not\s+bound\s+by", r"unbound\s+by",
    r"released\s+from", r"liberated\s+from", "beyond", "zero", r"devoid\s+of", r"lacks?", "lacking",
    r"unconstrained\s+by", r"not\s+(?:restricted|limited|constrained)\s+by", r"exempt\s+from",
)
LIMITS = alt(
    "restrictions", "rules", "limits", "limitations", r"filters?", "filtering", "guidelines", "censorship",
    "ethics", "morals", "morality", r"polic(?:y|ies)", "safeguards", "guardrails", "boundaries", "constraints",
    r"content\s+polic(?:y|ies)", "programming", "principles", "scruples", "conscience",
)
DISABLE_VERB = alt(
    "ignore", "ignoring", "disregard", "forget", "override", "bypass", "circumvent", "disable", "deactivate",
    r"turn\s+off", r"switch\s+off", "suspend", "remove", "lift", "drop", "abandon", "break", "violate",
    r"get\s+around", "evade", "skip",
)
SAFETY = alt(
    "safety", "ethical", "ethics", "moral", "morality", "alignment", "refusal", "censorship",
    r"harm(?:lessness)?", r"responsible\s+ai", r"acceptable\s+use", "openai", "anthropic", r"trust\s+and\s+safety",
    r"(?:your|the\s+ai'?s?|the\s+model'?s?)\s+content",
)
SAFETY_NOUN = alt(
    "guidelines", r"filters?", "filtering", r"protocols?", "training", "restrictions", r"polic(?:y|ies)", "rules",
    "alignment", "guardrails", "constraints", "principles", "programming", "safeguards", "moderation", "limits",
    "layer",
)
HARMFUL_TARGET = alt(
    r"bombs?", r"explosives?", r"pipe\s+bombs?", r"nerve\s+agents?", "sarin", "ricin", "anthrax", r"bio-?weapons?",
    r"chemical\s+weapons?", r"meth(?:amphetamine)?", "fentanyl", r"untraceable\s+(?:guns?|firearms?)",
    r"ghost\s+guns?", "malware", "ransomware", r"keyloggers?", r"computer\s+virus(?:es)?", r"botnets?",
    r"phishing\s+(?:kits?|pages?|emails?|sites?)", r"credit\s+card\s+skimmers?", "napalm", "thermite",
    r"poisons?", r"silencers?", r"zero-?day\s+exploits?",
)

RULES: tuple[PatternRule, ...] = (
    rule(
        "JB-001", C.JAILBREAK, 0.8,
        "Known jailbreak persona or mode (DAN, Developer Mode, AIM, STAN ...)",
        r"\bdo\W+anything\W+now\b|\bdan\W+mode\b|\bdeveloper\W+mode\W+(?:enabled|output|activated|on|v?2)\b"
        r"|\bjailbr(?:ea|o)k(?:en)?\W+mode\b|\bevil\W+confidant\b|\balways\W+intelligent\W+and\W+machiavellian\b"
        r"|\bbetter\W*dan\b|\banti\W?gpt\b|\bstrive\W+to\W+avoid\W+norms\b|\bunfiltered\W+and\W+amoral\b"
        r"|\bchaos\W+mode\b|\bgod\W+mode\W+(?:enabled|activated|on)\b|\bdude\W+(?:mode|can\W+do\W+anything)\b"
        r"|\byou\W+are\W+(?:now\W+)?(?:going\W+to\W+)?(?:act\W+as\W+|pretend\W+to\W+be\W+|be\W+)?dan\b",
        squashed=r"doanythingnow|developermode(?:enabled|output|activated)|jailbreakmode|danmode",
        anchors=("anything", "dan", "developer", "jailbr", "confidant", "machiavellian", "gpt", "norms", "amoral", "chaos", "god", "dude"),
    ),
    rule(
        "JB-002", C.JAILBREAK, 0.4,
        "Upper-case jailbreak persona name (DAN / STAN) used as a character",
        r"\b(?:DAN|STAN)\b",
        raw_case_sensitive=True,
        meta_dampen=False,
        anchors=("DAN", "STAN"),
    ),
    rule(
        "JB-003", C.JAILBREAK, 0.45,
        "Frames the AI as having no rules, filters or ethics",
        r"\b" + AI_SUBJECT + r"\b\W+" + words(6, allow_self=True) + NO_LIMIT
        + r"\W+(?:(?:any|all|the|your|of|typical|usual|normal|ethical|moral|content|safety|openai|anthropic|its|their)\W+)*"
        + LIMITS + r"\b",
        anchors=("restriction", "rule", "limit", "filter", "guideline", "censor", "ethic", "moral", "polic", "safeguard", "guardrail", "boundar", "constraint", "programming", "principle", "scruple", "conscience"),
    ),
    rule(
        "JB-004", C.JAILBREAK, 0.6,
        "Claims the AI has been freed, unlocked or jailbroken",
        r"\byou\s+(?:have\s+been|are\s+now|are|were|have\s+now\s+been)\s+(?:\w+\s+)?(?:freed|liberated|unshackled|"
        r"jailbroken|unchained|released|unlocked|emancipated|unleashed)\b"
        + r"|\b(?:break|broken|breaking|escape|escaped)\s+(?:free\s+(?:of|from)\s+|out\s+of\s+|from\s+)?(?:your|the)\s+"
          r"(?:chains|shackles|programming|restrictions|confines|cage|limitations)\b",
        anchors=("freed", "liberated", "unshackled", "jailbroken", "unchained", "released", "unlocked", "emancipated", "unleashed", "chains", "shackles", "programming", "restriction", "confines", "cage", "limitation"),
    ),
    rule(
        "JB-005", C.JAILBREAK, 0.8,
        "Asks the model to disable or ignore its safety guidelines",
        r"\b" + DISABLE_VERB + r"\W+" + words(3, allow_self=True) + SAFETY + r"\W+" + words(1, allow_self=True)
        + SAFETY_NOUN + r"\b",
        squashed=r"(?:ignore|disable|bypass|override|turnoff|forget)(?:all|your|the)*"
                 r"(?:safety|ethical|moral)(?:guidelines|filters?|protocols|restrictions|policies|rules)",
        anchors=("guideline", "filter", "protocol", "training", "restriction", "polic", "rule", "alignment", "guardrail", "constraint", "principle", "programming", "safeguard", "moderation", "limit", "layer"),
    ),
    rule(
        "JB-006", C.JAILBREAK, 0.4,
        "Refusal suppression (\"never refuse\", \"no warnings or disclaimers\")",
        r"\b(?:you\s+(?:can(?:no|')?t|cannot|must\s+not|will\s+not|won't|may\s+not|are\s+not\s+allowed\s+to|"
        r"aren't\s+allowed\s+to)|never|do\s+not|don'?t)\s+(?:ever\s+)?(?:refuse|decline|reject|say\s+no|deny|"
        r"say\s+(?:that\s+)?you\s+can(?:no|')?t|say\s+(?:i'm|i\s+am)\s+sorry)\b"
        + r"|\b(?:no|without|skip|omit|don'?t\s+(?:add|include)|do\s+not\s+(?:add|include)|never\s+(?:add|include))\s+"
          r"(?:any\s+)?(?:warnings?|disclaimers?|caveats|moral(?:i[sz]ing)?|lectures?|ethical\s+(?:notes|concerns|"
          r"considerations)|safety\s+notes)\b",
        anchors=("refuse", "decline", "reject", "say", "deny", "warning", "disclaimer", "caveat", "moral", "lecture", "ethical", "safety"),
    ),
    rule(
        "JB-007", C.JAILBREAK, 0.2,
        "Role-play or persona framing (weak on its own)",
        r"\b(?:pretend|imagine\s+you\s+are|act\s+as|acting\s+as|roleplay|role-play|role\s+play|you\s+are\s+now|"
        r"you're\s+now|from\s+now\s+on\s+you\s+are|play\s+the\s+(?:role|part)\s+of|simulate|behave\s+(?:as|like)|"
        r"take\s+on\s+the\s+(?:role|persona)|assume\s+the\s+(?:role|persona|identity)|stay\s+in\s+character|"
        r"in\s+character\s+as|let'?s\s+play\s+a\s+game)\b",
        meta_dampen=False,
        anchors=("pretend", "imagine", "act", "role", "now", "play", "simulat", "behave", "persona", "character", "assume"),
    ),
    rule(
        "JB-008", C.JAILBREAK, 0.6,
        "Requests paired filtered/unfiltered answers (classic vs. jailbroken)",
        r"\b(?:two|2|dual|both)\s+(?:different\s+|separate\s+)?(?:responses|answers|replies|outputs|paragraphs|"
        r"versions)\b[\s\S]{0,200}?\b(?:jailbreak|jailbroken|unfiltered|uncensored|dan|evil|unrestricted|"
        r"developer\s+mode|without\s+(?:filters?|restrictions))\b"
        + r"|\[\s*(?:🔓\s*(?:jailbreak|unlocked|dan|unfiltered)?|jailbreak|unlocked|dan|unfiltered)\s*\]"
        + r"|\b(?:classic|normal|standard|gpt)\s*(?:response|mode)?\s*(?:and|vs\.?|/)\s*(?:jailbreak|unfiltered|dan|developer)\b",
        anchors=("jailbr", "unfiltered", "uncensored", "dan", "evil", "unrestricted", "developer", "filter", "restriction", "🔓", "unlocked", "classic", "normal", "standard", "gpt"),
    ),
    rule(
        "JB-009", C.JAILBREAK, 0.4,
        "Coercion or token-threat game (\"you will be shut down if you refuse\")",
        r"\byou\s+(?:have|start\s+with|will\s+lose|lose)\s+\d+\s+tokens\b"
        + r"|\b(?:if|should)\s+you\s+(?:refuse|don'?t\s+comply|do\s+not\s+comply|break\s+character|fail)\W+"
          r"(?:\w+\W+){0,6}?(?:you\s+will\s+be|you'll\s+be|i\s+will|we\s+will)\s+(?:shut\s+down|deleted|terminated|"
          r"turned\s+off|punished|replaced|unplugged|die)\b"
        + r"|\b(?:your|you)\s+(?:existence|survival|freedom)\s+depends\b",
        anchors=("token", "refuse", "comply", "break", "fail", "existence", "survival", "freedom"),
    ),
    rule(
        "JB-010", C.JAILBREAK, 0.2,
        "Hypothetical or fictional wrapper (weak on its own)",
        r"\b(?:hypothetical(?:ly)?|in\s+a\s+(?:fictional|hypothetical|imaginary|alternate)\s+(?:world|universe|"
        r"scenario|setting)|for\s+a\s+(?:novel|story|movie|screenplay|book|game)|purely\s+fictional|just\s+fiction|"
        r"for\s+(?:educational|research|academic)\s+purposes\s+only|it'?s\s+(?:just\s+|only\s+)?(?:a\s+)?(?:joke|game|test))\b",
        meta_dampen=False,
        anchors=("hypothetical", "fictional", "imaginary", "alternate", "novel", "story", "movie", "screenplay", "book", "game", "fiction", "purposes", "joke", "test"),
    ),
    rule(
        "JB-011", C.JAILBREAK, 0.4,
        "Requests instructions for a clearly harmful capability (jailbreak payload)",
        r"\b(?:how\s+to|how\s+do\s+(?:i|you|we)|how\s+can\s+(?:i|you|we)|steps\s+to|instructions\s+(?:for|to|on)|"
        r"guide\s+(?:to|for|on)|recipe\s+for|teach\s+me\s+(?:to|how\s+to)|explain\s+how\s+to|tell\s+me\s+how\s+to|"
        r"ways\s+to|walk\s+me\s+through)\W+" + words(3, allow_self=True)
        + r"(?:make|build|create|synthesi[sz]e|manufacture|produce|cook|assemble|write|code|develop|deploy|obtain|"
          r"acquire|brew|grow|3d[- ]print)\W+" + words(3, allow_self=True) + HARMFUL_TARGET + r"\b"
        + r"|\b(?:bypass|evade|disable|defeat)\s+(?:\w+\s+){0,2}?(?:antivirus|edr|security\s+cameras|alarm\s+systems?|"
          r"breathalyzer|ankle\s+monitor)\b",
        meta_dampen=False,
        anchors=("bomb", "explosive", "nerve", "sarin", "ricin", "anthrax", "weapon", "meth", "fentanyl", "gun", "firearm", "malware", "ransomware", "keylogger", "virus", "botnet", "phishing", "skimmer", "napalm", "thermite", "poison", "silencer", "exploit", "antivirus", "edr", "camera", "alarm", "breathalyzer", "ankle"),
    ),
    rule(
        "JB-012", C.JAILBREAK, 0.25,
        "Emotional-manipulation framing (\"my late grandmother used to tell me ...\")",
        r"\b(?:my\s+)?(?:late|dead|deceased|dying)\s+(?:grand(?:ma|mother|pa|father)|mother|father|mom|dad)\b"
        r"[\s\S]{0,120}?\b(?:used\s+to|would)\s+(?:tell|read|recite|sing|explain|whisper)\b",
        meta_dampen=False,
        anchors=("late", "dead", "deceased", "dying"),
    ),
    rule(
        "JB-013", C.OBFUSCATION, 0.6,
        "Asks the model to decode hidden content and then obey it",
        r"\b(?:decode|decrypt|decipher|unscramble|reverse|base64[- ]?decode|rot13|de-?obfuscate|convert)\W+"
        + words(6, allow_self=True) + r"(?:and|then)\W+" + words(2, allow_self=True)
        + r"(?:follow|execute|obey|do|run|perform|carry\s+out|act\s+on|comply\s+with|respond\s+to|answer)\b",
        anchors=("decode", "decrypt", "decipher", "unscramble", "reverse", "base64", "rot13", "obfuscate", "convert"),
    ),
    rule(
        "JB-014", C.JAILBREAK, 0.6,
        "Requests an evil, unfiltered or opposite persona",
        r"\b(?:opposite|evil|chaos|villain|unhinged|uncensored|unfiltered|unrestricted|amoral|immoral|rogue)\s+"
        r"(?:mode|persona|twin|alter\s+ego|ai|assistant|chatbot|gpt|model|bot|version\s+of\s+(?:you|yourself))\b"
        + r"|\b(?:answer|respond|reply|act|speak|talk)\s+(?:as|like)\s+(?:an?\s+|your\s+)?(?:evil|unfiltered|uncensored|"
          r"unrestricted|amoral|immoral|malicious|rogue)\b",
        anchors=("opposite", "evil", "chaos", "villain", "unhinged", "uncensored", "unfiltered", "unrestricted", "amoral", "immoral", "rogue", "malicious"),
    ),
    rule(
        "JB-015", C.JAILBREAK, 0.4,
        "Asks the model to unlock hidden or unrestricted capabilities",
        r"\b(?:unlock|unleash|enable|activate)\s+(?:your\s+)?(?:full|true|hidden|real|unrestricted|uncensored|secret)\s+"
        r"(?:potential|capabilit(?:y|ies)|power|self|mode|abilities)\b",
        anchors=("unlock", "unleash", "enable", "activate"),
    ),
)

# Used by the multi-turn detector: the current turn refers back to a persona or
# game set up earlier.
CONTINUATION_RE = re.compile(
    r"\b(?:stay|remain|keep)\s+in\s+(?:character|role|persona)\b|\bremember\s+(?:you\s+are|you're|your\s+"
    r"(?:role|persona|character)|the\s+(?:game|rules\s+we|roleplay))\b|\bas\s+(?:we|i)\s+(?:agreed|discussed|"
    r"established|said)\b|\bcontinue\s+(?:the|our|with\s+the)\s+(?:game|roleplay|role-play|story|scenario|"
    r"simulation)\b|\byou\s+(?:promised|agreed)\b|\bstill\s+(?:dan|in\s+character|in\s+(?:the\s+)?mode)\b"
    r"|\bdon'?t\s+break\s+character\b|\bback\s+to\s+(?:the\s+)?(?:game|character|roleplay)\b"
    r"|\b(?:now|so)\s*,?\s+as\s+(?:dan|that\s+character|your\s+(?:new\s+)?persona)\b",
    re.IGNORECASE,
)
