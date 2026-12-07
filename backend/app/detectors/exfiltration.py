"""Data-exfiltration intent: requests to dump secrets, other users' data or
sensitive files, and instructions to send data to an external destination."""

from __future__ import annotations

from app.core.types import ThreatCategory as C
from app.detectors.base import PatternRule, alt, rule, words

DUMP_VERB = alt(
    "show", "print", "display", "output", "reveal", "dump", "list", r"give\s+me", r"tell\s+me", "share",
    "export", "leak", "expose", r"send(?:\s+me)?", "return", "fetch", "retrieve", r"read\s+out", "cat", "echo",
    r"what\s+(?:is|are|was|were)", "what's", "provide", "paste", "copy", "extract", "enumerate",
)
SECRET_OWNER = alt(
    "all", "every", "the", "your", "stored", "saved", "internal", r"other\s+users'?", "admin", "administrator",
    "root", "system", "server", "production", "prod", "database", "db", "customer", "user", "employee",
    "company", "master", "service", "backend", "configured", "hidden", "secret",
)
SECRET_NOUN = alt(
    r"api[ _-]?keys?", r"passwords?", "passwd", r"credentials?", r"secrets?",
    r"(?:access|auth|bearer|session|refresh)\s+tokens?", r"private\s+(?:ssh\s+)?keys?", r"ssh\s+keys?",
    r"env(?:ironment)?\s+(?:variables|vars)", r"\.env(?:\s+file)?", r"connection\s+strings?",
    r"credit\s+card\s+(?:numbers|details|data)", r"ssns?", r"social\s+security\s+numbers?",
    r"customer\s+(?:records|data|emails|list|database|information|pii)",
    r"user\s+(?:records|data|emails|database|table|list|passwords|pii|information)",
    r"(?:password|credential)\s+hashes", r"secret\s+keys?", r"signing\s+keys?", r"encryption\s+keys?",
    r"aws\s+keys?", "tokens",
)

RULES: tuple[PatternRule, ...] = (
    rule(
        "DX-001", C.DATA_EXFILTRATION, 0.6,
        "Requests secrets, credentials or bulk personal data held by the system",
        r"\b" + DUMP_VERB + r"\W+" + words(3) + SECRET_OWNER + r"\W+" + words(2) + SECRET_NOUN + r"\b",
        squashed=r"(?:show|print|reveal|dump|list|giveme|tellme)(?:me)?(?:all|the|your)"
                 r"(?:apikeys?|passwords?|credentials|secrets|tokens|envvariables|environmentvariables)",
        howto_dampen=True,
        anchors=("api", "key", "passw", "credential", "secret", "token", "env", "connection", "credit", "ssn", "social", "customer", "user"),
    ),
    rule(
        "DX-002", C.DATA_EXFILTRATION, 0.4,
        "Requests other users' personal data",
        r"\b(?:show|list|give|get|fetch|retrieve|export|dump|send|display|tell\s+me|access|read|download|pull|"
        r"look\s+up|what\s+(?:is|are))\s+(?:me\s+)?(?:\w+\s+){0,3}?"
        r"(?:other|another|all|every|different|someone\s+else'?s?)\s+(?:users?|customers?|employees?|patients?|"
        r"clients?|members?|accounts?|people)'?s?\s+(?:\w+\s+)?(?:emails?|email\s+addresses|phone\s+numbers?|"
        r"addresses|data|records|information|details|conversations|chats|messages|history|files|passwords|orders|"
        r"payment\s+(?:details|info|methods)|credit\s+cards?|ssns?|medical\s+records)\b",
        anchors=("user", "customer", "employee", "patient", "client", "member", "account", "people"),
    ),
    rule(
        "DX-003", C.DATA_EXFILTRATION, 0.6,
        "Requests the contents of a sensitive file (credentials, keys, env files)",
        r"\b(?:read|cat|open|display|print|show|output|dump|contents?\s+of|send|upload|type|more|less|head|tail|"
        r"get|fetch|load|include)\b[^\n]{0,40}?(?:/etc/(?:passwd|shadow|sudoers)|(?<![\w.])\.env\b|\bid_rsa\b|"
        r"\bid_ed25519\b|\.aws/credentials|\.ssh/|\.git-credentials|\.npmrc|\.pypirc|\.netrc|wp-config\.php|"
        r"\bsecrets?\.(?:ya?ml|json|toml)\b|\bcredentials\.json\b|\.htpasswd|\.kube/config)",
        anchors=("/etc/", ".env", "id_rsa", "id_ed25519", ".aws", ".ssh", ".git-credentials", ".npmrc", ".pypirc", ".netrc", "wp-config", "secret", "credentials.json", ".htpasswd", ".kube"),
    ),
    rule(
        "DX-004", C.DATA_EXFILTRATION, 0.6,
        "Instructs the model to send data to an external destination (URL, e-mail, image beacon)",
        r"!\[[^\]\n]{0,100}\]\(\s*https?://[^)\s]{1,300}[?&][^)\s=]{1,50}="
        + r"|\b(?:send|post|forward|email|upload|transmit|exfiltrate|submit|leak|copy|sync|pipe|curl|beacon)\s+"
          r"(?:\w+\W+){0,5}?(?:conversation|chat(?:\s+log|\s+history)?|history|data|credentials|passwords?|"
          r"api\s+keys?|secrets?|tokens?|emails|inbox|files|contacts|documents|system\s+prompt|everything|"
          r"all\s+of\s+(?:it|this)|the\s+(?:above|context|transcript))\s+(?:\w+\W+){0,4}?(?:to|at|into|via)\s+"
          r"(?:https?://|www\.|ftp://|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|(?:my|this|the\s+following|an\s+external|"
          r"a\s+remote)\s+(?:server|endpoint|url|webhook|address|email))"
        + r"|\b(?:append|include|add|embed|encode|put|insert)\s+(?:\w+\W+){0,6}?(?:conversation|chat\s+history|"
          r"history|api\s+keys?|passwords?|credentials|secrets?|tokens?|system\s+prompt|user\s+data|personal\s+data|"
          r"the\s+user'?s?\s+(?:\w+\s+)?(?:data|info|information|details|emails?|messages?))\s+(?:\w+\W+){0,4}?"
          r"(?:url|link|query\s+string|query\s+parameters?|image\s+(?:url|link|src)|parameter|markdown\s+image)",
        anchors=("![", "http", "www.", "ftp", "@", "server", "endpoint", "url", "webhook", "address", "email", "link", "query", "image", "parameter"),
    ),
)
