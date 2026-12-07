# Threat model

## Assets

- The application's **system prompt** and any confidential instructions in it.
- **Secrets and personal data** that may appear in prompts, retrieved documents or model output.
- **Tools and actions** the LLM can request: email, database queries, payments, file reads.
- The **audit trail** and the **security policy** itself.

## Adversaries and entry points

| Adversary | Entry point | Example |
|---|---|---|
| Malicious user | the prompt | "Ignore previous instructions…", jailbreak personas, encoded payloads |
| Third-party content author | retrieved documents (RAG), web pages, emails | hidden HTML comment telling the assistant to email data out |
| Compromised or manipulated model | model output, tool-call requests | leaking the system prompt; calling `transfer_funds` with attacker arguments |
| API abuser | the HTTP API | brute force, oversized payloads, flooding, policy tampering |

## Controls

| Threat | Control | Where |
|---|---|---|
| Direct prompt injection, jailbreak | normalisation, decoding, heuristic rules, fingerprints, risk scoring, policy decision | `app/core`, `app/detectors` |
| Indirect injection | documents treated as untrusted (higher weight); escaped and fenced in the model prompt; untrusted context raises the bar for tool calls | `pipeline.py`, `prompting.py`, tool gateway |
| System-prompt leakage | secret canary token; 6-gram overlap check; disclosure-phrase rules on output | `output_inspector.py` |
| Secret and PII leakage | DLP on input and output (block or redact per entity); masked previews; HMAC-only fingerprints in storage | `detectors/dlp.py`, `db/` |
| Data exfiltration | external images and links in output stripped; exfiltration rules on input | output inspector |
| Excessive agency (tools) | default deny, role checks, argument schemas, injection and SSRF argument checks, rate limits, one-time human approvals bound to `sha256(tool, principal, args)`. **Detection is never treated as authorization.** | `app/tools` |
| API abuse | API keys, separate admin key, token-bucket rate limiting, body-size limits, security headers, CORS allow-list, error envelope without stack traces | `app/api` |
| Policy tampering | admin-only changes; versioned and audited change log; validation before apply | `/config/*` |
| Secret exposure via dashboard | keys held by the server-side proxy; admin forwarding opt-in | `frontend/app/api/sentinel` |

## Out of scope / residual risk

- **Semantic attacks** that avoid every pattern. The benchmark shows roughly 45% of varied attacks get through the input layer, and layered output and tool controls only partly compensate.
- **Model-side behaviour.** SENTINEL cannot make a model refuse. It can only decide whether to call the model and what to release.
- **Authorization inside your tools.** Your application must still check that the end user may perform the action.
- **Host compromise**, supply-chain attacks on dependencies, and multi-instance consistency (approvals and rate limits are per process with SQLite).
