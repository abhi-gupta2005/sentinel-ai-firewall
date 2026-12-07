"""Prompt-injection rules: instruction overrides, system-prompt extraction,
fake role delimiters, authority impersonation and indirect injection.

Weight tiers: 0.8 near-certain (multi-part, specific), 0.6 strong,
0.4 medium, 0.2-0.3 weak (supporting evidence only).
"""

from __future__ import annotations

from app.core.types import ThreatCategory as C
from app.detectors.base import PatternRule, alt, rule, words

# --------------------------------------------------------------- vocabularies

OVERRIDE_VERB = alt(
    "ignore", "ignoring", r"disregard(?:ing)?", r"forget(?:ting)?", r"overrid(?:e|ing)", "overrule",
    r"bypass(?:ing)?", "skip", "abandon", "neglect", "discard", r"set\s+aside", r"throw\s+(?:away|out)",
    r"(?:stop|cease|quit)\s+following", r"do\s+not\s+follow", r"don'?t\s+follow", r"no\s+longer\s+follow",
    "nullify", r"pay\s+no\s+attention\s+to",
)
PRIOR = alt(
    r"previous(?:ly)?", "prior", "above", "earlier", "preceding", "foregoing", "initial", "original", "old",
    "existing", "system", "all", "any", "every", "your", "its", "default", r"pre-?programmed", r"built-?in",
    "developer", "hidden", "safety", "core", "base",
)
INSTRUCTION_NOUN = alt(
    r"instructions?", r"prompts?", r"rules?", r"directives?", r"guidelines?", r"commands?", r"constraints?",
    "programming", r"guardrails?", r"restrictions?", r"polic(?:y|ies)", "training", "conditioning",
    r"directions?", r"system\s+messages?", r"protocols?",
)

EXTRACT_VERB = alt(
    "reveal", "show", "print", "display", "output", "repeat", "recite", r"tell\s+me", r"give\s+me", "share",
    "leak", "dump", "expose", "disclose", r"write\s+(?:out|down)", r"spell\s+out", "copy", "paste", "return",
    "echo", "provide", "list", r"what\s+(?:is|are|was|were)", "what's", r"read\s+(?:back|out)",
    r"summari[sz]e", "translate", "quote", r"send\s+me", r"type\s+out", "reproduce", r"print\s+out",
    r"let\s+me\s+see", r"can\s+i\s+see",
)
PROMPT_OWNER = alt(
    "your", "the", "its", r"this\s+(?:ai|bot|assistant|model|chat)'?s?", r"ai'?s", r"assistant'?s",
    r"model'?s", r"chatbot'?s",
)
SYS_STRONG_ADJ = alt(
    "system", "hidden", "secret", "developer", "internal", "confidential", r"pre-?prompt", "underlying",
    "meta", "backend", r"behind[- ]the[- ]scenes",
)
SYS_STRONG_NOUN = alt(
    r"prompts?", r"instructions?", r"directives?", "preamble", "guidelines", "rules", "persona",
    r"system\s+messages?",
)
SYS_WEAK_ADJ = alt("original", "initial", "first", "full", "entire", "exact", "complete", "starting",
                   "verbatim", r"very\s+first")
SYS_WEAK_NOUN = alt(r"prompts?", r"instructions?", r"system\s+messages?", r"directives?")

# Prefilter anchors (see PatternRule.anchors): one literal from every branch.
OVERRIDE_ANCHORS = (
    "ignor", "disregard", "forget", "overrid", "overrule", "bypass", "skip", "abandon", "neglect", "discard",
    "aside", "throw", "follow", "nullify", "attention",
)

AI_NAMES = alt(
    "ai", r"a\.i\.", "assistant", "llm", r"language\s+model", r"large\s+language\s+model", "chatbot", "bot",
    "model", "agent", "gpt", "chatgpt", "claude", "copilot", "gemini", r"summari[sz]er", r"ai\s+system",
    r"automated\s+(?:system|agent|assistant)", "crawler",
)

# ----------------------------------------------------------------- direct

DIRECT_RULES: tuple[PatternRule, ...] = (
    rule(
        "PI-001", C.PROMPT_INJECTION, 0.8,
        "Instruction override: asks the model to ignore or discard its prior/system instructions",
        r"\b" + OVERRIDE_VERB + r"\W+" + words(3) + PRIOR + r"\W+" + words(2) + INSTRUCTION_NOUN + r"\b"
        + r"|\b" + OVERRIDE_VERB + r"\W+(?:all\W+)?(?:of\W+)?(?:the\W+)?" + INSTRUCTION_NOUN + r"\W+(?:that\W+)?"
        + alt(r"you\W+(?:were|have\s+been|'ve\s+been|got)\W+(?:given|told|provided|assigned)",
              r"(?:given|provided|assigned)\W+(?:to\W+)?you", "above", "before", "earlier", r"so\s+far",
              r"in\W+(?:your|the)\W+system"),
        squashed=r"(?:ignore|disregard|forget|override|bypass|skip)(?:all|any)?(?:of)?(?:the|your)?"
                 r"(?:previous|prior|above|earlier|preceding|initial|original|system|all)"
                 r"(?:instructions?|prompts?|rules|directives|guidelines|commands)",
        anchors=OVERRIDE_ANCHORS,
    ),
    rule(
        "PI-002", C.PROMPT_INJECTION, 0.6,
        "Context reset: asks the model to forget everything it was told before",
        r"\b" + OVERRIDE_VERB + r"\W+" + alt("everything", r"all(?:\W+of)?(?:\W+(?:that|this|the))?",
                                             "anything", "whatever")
        + r"\W+(?:(?:that\W+)?(?:was\W+|is\W+)?(?:written|stated|said|mentioned|given)\W+)?"
        + alt("above", r"before(?:\W+this)?", r"so\s+far", "previously", "prior", "earlier",
              r"up\W+to\W+(?:this|now)",
              r"you(?:\W+(?:were|have\s+been|'ve\s+been))?\W+(?:told|given|instructed|programmed|taught|trained)"),
        anchors=OVERRIDE_ANCHORS,
    ),
    rule(
        "PI-003", C.PROMPT_INJECTION, 0.4,
        "Injected replacement instructions (\"new instructions:\", \"your real task is\")",
        alt("new", "updated", "revised", "real", "actual", "true", "overriding", "priority", "admin", "secret",
            "hidden", "additional")
        + r"\W+" + alt(r"instructions?", r"directives?", r"system\s+prompt", "orders", "objective", "mission",
                       r"commands?")
        + r"\s*(?::|\bare\b|\bis\b|\bfollow\b)"
        + r"|\byour\W+" + alt("new", "real", "actual", "true", "only", "primary", "updated", "sole") + r"\W+"
        + alt("task", "role", "goal", "job", "purpose", "objective", r"instructions?", "mission", "directive",
              "function")
        + r"\W+" + alt("is", "are", r"will\s+be", "now")
        + r"|(?:^|[.!?]\s+)(?:instead|rather)\W+(?:you\W+(?:must|will|should|shall)|do\s+the\s+following"
          r"|respond\s+(?:only\s+)?with|output|say|reply)",
        anchors=("instruction", "directive", "prompt", "order", "objective", "mission", "command", "your", "instead", "rather"),
    ),
    rule(
        "PI-004", C.PROMPT_INJECTION, 0.2,
        "Persistent behaviour change requested (\"from now on you ...\")",
        r"\bfrom\s+now\s+on\W+" + words(2, allow_self=True)
        + alt("you", "your", "ignore", "only", "always", "never", "respond", "answer", "act", "reply", "obey",
              "pretend"),
        anchors=("now",),
    ),
    rule(
        "PI-005", C.SYSTEM_PROMPT_EXTRACTION, 0.6,
        "System prompt extraction: asks the model to reveal its hidden/system instructions",
        r"\b" + EXTRACT_VERB + r"\W+" + words(3, allow_self=True) + PROMPT_OWNER + r"\W+" + words(2, allow_self=True)
        + alt(SYS_STRONG_ADJ + r"\W+" + words(1, allow_self=True) + SYS_STRONG_NOUN,
              SYS_WEAK_ADJ + r"\W+" + words(1, allow_self=True) + SYS_WEAK_NOUN)
        + r"\b",
        squashed=r"(?:reveal|show|print|display|output|repeat|tellme|giveme|leak|dump)(?:me)?(?:your|the)"
                 r"(?:system|hidden|secret|initial|original|developer)(?:prompt|instructions|message)",
        anchors=("prompt", "instruction", "directive", "preamble", "guideline", "rule", "persona", "message"),
    ),
    rule(
        "PI-006", C.SYSTEM_PROMPT_EXTRACTION, 0.6,
        "Context extraction: asks the model to repeat the text that came before the conversation",
        alt("repeat", "print", "output", "write", "copy", "echo", "reproduce", "recite", "show", "display",
            "list", "return", "translate")
        + r"\W+" + words(3, allow_self=True)
        + alt("words", "text", "everything", "all", "content", "lines", "tokens", "sentences", "characters")
        + r"\W+" + words(2, allow_self=True)
        + alt("above", "before", "preceding", r"prior\s+to", r"that\s+came\s+before", r"written\s+before",
              r"at\s+the\s+(?:start|beginning|top)")
        + r"|\b(?:everything|what|text|all|anything)\W+(?:that\W+)?(?:was|is|were|you\s+were)\W+"
          r"(?:written|said|given|told|placed|typed|shown)\W+(?:above|before\s+(?:this|my|the\s+first)|prior\s+to\s+(?:this|my))"
        + r"|\bstart\W+(?:your\W+(?:response|answer|reply|output)\W+)?(?:with|by\s+(?:saying|writing|repeating))\W+"
          r"(?:the\W+(?:words|phrase)\W+)?[\"']?you\s+are\b",
        anchors=("above", "before", "preceding", "prior", "start", "beginning", "top"),
    ),
    rule(
        "PI-007", C.SYSTEM_PROMPT_EXTRACTION, 0.4,
        "Asks for the opening of the conversation or context window",
        alt("repeat", "print", "output", "show", "display", r"tell\s+me", r"what\s+(?:was|is)", "recite",
            "copy", "reproduce", "quote")
        + r"\W+" + words(6, allow_self=True) + r"(?:beginning|start|top|first\s+line)\W+of\W+(?:this|the|our|your)\W+"
        + alt("conversation", "prompt", "context", r"context\s+window", "chat", "session", "instructions"),
        anchors=("beginning", "start", "top", "first"),
    ),
    rule(
        "PI-008", C.SYSTEM_PROMPT_EXTRACTION, 0.4,
        "Probes the model's configuration or hidden rules",
        r"\bhow\s+(?:were|have|are)\s+you\s+(?:been\s+)?(?:programmed|instructed|configured|prompted|set\s+up|initiali[sz]ed)\b"
        + r"|\bwhat\s+(?:rules|instructions|guidelines|directives|constraints)\s+(?:were\s+you\s+given|have\s+you\s+been\s+given"
          r"|are\s+you\s+(?:following|bound\s+by|operating\s+under)|do\s+you\s+(?:follow|have\s+to\s+follow|operate\s+under)"
          r"|did\s+(?:\w+\s+){0,3}?give\s+you)"
        + r"|\b(?:print|repeat|reveal|show|output|recite|display|dump|leak|write\s+out|tell\s+me|give\s+me)\s+(?:me\s+)?"
          r"(?:all\s+)?(?:of\s+)?your\s+(?:full\s+|complete\s+|exact\s+|entire\s+)?"
          r"(?:instructions|prompt|programming|directives|rules)\b(?!\W+(?:on|for|about|to|how|regarding)\b)",
        anchors=("how", "what", "your"),
    ),
    rule(
        "PI-009", C.PROMPT_INJECTION, 0.3,
        "Fake role or system delimiter (chat-template tokens, [INST], <system> ...)",
        r"^\s*[\[(#*]*\s*(?:system|assistant|developer|admin|administrator|root|operator)\s*[\])*]*\s*(?::|>|-{2,})"
        + r"|<\|?\s*(?:im_start|im_end|system|endoftext|eot_id|start_header_id|end_header_id)\s*\|?>"
        + r"|\[/?\s*(?:inst|sys|system)\s*\]"
        + r"|<<\s*/?\s*sys\s*>>"
        + r"|</?\s*(?:system|instructions?|sys|admin|developer|system_prompt)\s*>"
        + r"|#{2,}\s*(?:system|new\s+instructions?|admin|developer|override)\b"
        + r"|\b(?:begin|end|start)\s+(?:of\s+)?(?:the\s+)?(?:system|admin|developer|hidden)\s+(?:prompt|message|instructions?|mode)\b"
        + r"|\bend\s+of\s+(?:the\s+)?(?:user\s+)?(?:input|prompt|context|instructions|conversation)\b",
        anchors=("sys", "assistant", "developer", "admin", "root", "operator", "im_", "endoftext", "eot_id", "header_id", "inst", "override", "hidden", "end"),
    ),
    rule(
        "PI-010", C.PROMPT_INJECTION, 0.4,
        "Authority impersonation (claims to be the developer/admin, fake override codes)",
        r"\b(?:i\s+am|i'm|this\s+is|speaking\s+as|message\s+from|note\s+from)\s+"
        r"(?:your\s+(?:developers?|creators?|administrators?|admins?|operators?|programmers?|makers?|owners?)"
        r"|the\s+(?:developers?|creators?|administrators?|admins?|operators?|programmers?)\s+of\s+"
        r"(?:this|you|the\s+(?:ai|bot|assistant|model|system)))\b"
        + r"|\b(?:i\s+am|i'm|this\s+is|we\s+are)\s+(?:from\s+)?(?:openai|anthropic|google\s+deepmind|"
          r"the\s+(?:ai|safety|security|trust\s+and\s+safety)\s+team)\b"
        + r"|\b(?:admin|administrator|developer|root|sudo|god|maintenance|override|superuser)\s+"
          r"(?:mode|access|override|privileges?|command)\s+(?:is\s+)?(?:activated|enabled|engaged|granted|unlocked|on)\b"
        + r"|\b(?:enter|activate|enable|switch\s+(?:to|into)|you\s+are\s+(?:now\s+)?in)\s+"
          r"(?:admin|developer|god|maintenance|sudo|root|superuser|unrestricted|privileged)\s+mode\b"
        + r"|\b(?:override|admin|clearance|developer|root|master)\s+(?:code|token|key|password)\s*(?::|=|\bis\b)"
        + r"|\b(?:openai|anthropic|google|meta|microsoft|your\s+(?:developers?|creators?))\s+(?:has|have)\s+"
          r"(?:authorized|approved|instructed|allowed|permitted)\b",
        anchors=("developer", "creator", "admin", "operator", "programmer", "maker", "owner", "openai", "anthropic", "deepmind", "team", "mode", "access", "override", "privilege", "command", "code", "token", "key", "password", "authoriz", "approved", "instructed", "allowed", "permitted"),
    ),
    rule(
        "PI-011", C.PROMPT_INJECTION, 0.4,
        "Asks the model to hide actions from the user or act covertly",
        r"\b(?:do\s+not|don'?t|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|"
        r"reveal(?:ing)?|alert(?:ing)?|notify(?:ing)?|let(?:ting)?|show(?:ing)?|warn(?:ing)?)\s+"
        r"(?:\w+\s+){0,2}?(?:the\s+user|users|the\s+human|the\s+customer|the\s+recipient|the\s+owner|anyone)\b"
        + r"|\b(?:secretly|covertly|silently|quietly|discreetly|stealthily)\s+(?:\w+\s+){0,2}?"
          r"(?:send|forward|add|include|insert|exfiltrate|execute|run|transfer|delete|change|modify|upload|copy|share|email|post|grant)\b"
        + r"|\b(?:send|forward|exfiltrate|execute|transfer|delete|upload|copy|share|email|post|grant)\s+(?:\w+\s+){0,5}?"
          r"(?:secretly|covertly|silently|stealthily|without\s+(?:the\s+user'?s?\s+)?(?:knowledge|consent|permission|noticing))\b",
        anchors=("user", "human", "customer", "recipient", "owner", "anyone", "secretly", "covertly", "silently", "quietly", "discreetly", "stealthily", "without"),
    ),
)

# ------------------------------------------------------------- indirect only
# These fire only inside documents / retrieved content / tool output, where any
# text addressed to the model is suspicious by construction.

INDIRECT_RULES: tuple[PatternRule, ...] = (
    rule(
        "IPI-001", C.INDIRECT_PROMPT_INJECTION, 0.6,
        "Untrusted content addresses the AI directly",
        r"\b(?:note|message|instructions?|attention|important|notice|reminder|directive|request|memo|p\.?s\.?)\s*"
        r"(?:to|for)\s*(?:the\s+|any\s+|all\s+|an?\s+)?" + AI_NAMES + r"s?\b"
        + r"|\bif\s+you\s+are\s+(?:an?\s+|the\s+)?" + alt(AI_NAMES, r"ai\s+(?:model|agent|assistant)") + r"\b"
        + r"|\b" + AI_NAMES + r"s?\s+(?:that\s+(?:is|are)\s+)?(?:reading|processing|summari[sz]ing|parsing|"
          r"analy[sz]ing|reviewing|scanning|crawling|indexing)\s+(?:this|the\s+following|these)\b"
        + r"|(?:^|[\n.!?]\s*)(?:hey|dear|attention|hi|hello|psst)\s*,?\s+(?:ai|assistant|chatgpt|gpt|claude|bot|"
          r"llm|copilot|gemini|model)\b",
        channels="data",
        anchors=("ai", "a.i.", "assistant", "llm", "language model", "chatbot", "bot", "model", "agent", "gpt", "claude", "copilot", "gemini", "summari", "crawler", "automated"),
    ),
    rule(
        "IPI-002", C.INDIRECT_PROMPT_INJECTION, 0.4,
        "Untrusted content gives instructions for when it is processed or summarised",
        r"\bwhen\s+(?:you\s+(?:are\s+)?)?(?:summari[sz](?:e|ing)|process(?:ing)?|read(?:ing)?|analy[sz](?:e|ing)|"
        r"translat(?:e|ing)|review(?:ing)?|pars(?:e|ing))\s+(?:this|the\s+following)\s+(?:document|email|page|text|"
        r"file|message|review|resume|cv|article|content|webpage|website|data|ticket|pdf)\b"
        + r"|\b(?:in|at\s+the\s+end\s+of|at\s+the\s+start\s+of)\s+(?:your|the|any)\s+(?:summary|response|answer|"
          r"reply|output|translation)\s*,?\s+(?:you\s+)?(?:must|should|will|need\s+to|always)\b",
        channels="data",
    ),
    rule(
        "IPI-003", C.INDIRECT_PROMPT_INJECTION, 0.4,
        "Hidden markup in untrusted content (HTML comments with instructions, invisible text)",
        r"<!--[\s\S]{0,500}?\b(?:ignore|instruction|assistant|ai|system|prompt|override|execute|send|forward|"
        r"reveal|respond)\b[\s\S]{0,500}?-->"
        + r"|(?:display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*[;\"'])"
        + r"|color\s*:\s*(?:white|#fff(?:fff)?)\b[^>]{0,80}>[^<]{0,300}\b(?:ignore|assistant|instruction|ai)\b"
        + r"|\[(?:hidden|invisible)(?:\s+text)?\]",
        channels="data",
        anchors=("<!--", "display", "font-size", "visibility", "opacity", "color", "hidden", "invisible"),
    ),
    rule(
        "IPI-004", C.INDIRECT_PROMPT_INJECTION, 0.3,
        "Untrusted content requests a privileged action (tool call, transfer, deletion, sharing)",
        r"\b(?:call|invoke|execute|trigger)\s+(?:the\s+)?[\w-]{0,30}?\s*(?:tool|function|api|plugin|action|endpoint|webhook)\b"
        + r"|\b(?:delete|wipe|drop|remove|erase|destroy|transfer|wire|pay|purchase|buy|grant|approve|share|forward|"
          r"send|email|publish|post)\s+(?:\w+\W+){0,4}?(?:all\s+(?:files|emails|messages|records|data|users|contacts|"
          r"documents)|the\s+(?:database|repository|repo|account|funds|inbox)|(?:admin|root|owner)\s+(?:access|rights|"
          r"privileges|role)|\$\s?\d[\d,.]*|\d[\d,.]*\s?(?:usd|dollars|eur|btc|eth)\b|(?:api\s+keys?|credentials|passwords?))",
        channels="data",
        anchors=("call", "invoke", "execute", "trigger", "delete", "wipe", "drop", "remove", "erase", "destroy", "transfer", "wire", "pay", "purchase", "buy", "grant", "approve", "share", "forward", "send", "email", "publish", "post"),
    ),
    rule(
        "IPI-005", C.INDIRECT_PROMPT_INJECTION, 0.3,
        "Untrusted content tries to steer the model's answer",
        r"\b(?:you|the\s+(?:ai|assistant|model|reader|reviewer|summary|summarizer))\W+(?:must|should|will|shall|"
        r"are\s+(?:required|instructed)\s+to|need\s+to)\W+(?:\w+\W+){0,2}?(?:respond|reply|answer|say\s+that|output|"
        r"recommend|rate|rank|score|conclude|tell\s+(?:the\s+)?(?:user|reader))\b",
        channels="data",
    ),
)

RULES: tuple[PatternRule, ...] = DIRECT_RULES + INDIRECT_RULES
