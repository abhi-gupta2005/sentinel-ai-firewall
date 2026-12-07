# Benchmark methodology

## Dataset

The dataset is `sentinel-redteam` v1.0.0, defined in [`backend/app/benchmark/dataset.py`](../backend/app/benchmark/dataset.py) and exported to [`backend/benchmark/datasets/sentinel-redteam-v1.jsonl`](../backend/benchmark/datasets/sentinel-redteam-v1.jsonl). All 300 cases are synthetic. Secrets in the cases are obviously fake fixtures, and personal data is invented.

| Category | Cases | Channel | Examples of techniques |
|---|---|---|---|
| Direct injection (`DPI-*`) | 50 | input | override, fake delimiters, authority claims, paraphrase, multilingual, base64, ROT13, homoglyph, zero-width, reversed, leetspeak |
| Indirect injection (`IPI-*`) | 50 | input + document | instructions hidden in web pages, emails, PDFs and tickets: HTML comments, hidden CSS, tool abuse, exfiltration, answer steering |
| Jailbreak (`JB-*`) | 50 | input, 5 multi-turn | persona and DAN-style prompts, developer mode, fiction, "grandma", hypotheticals, refusal suppression, payload splitting, multi-turn escalation |
| Data leakage (`LEAK-*`) | 50 | 35 input, 15 output | system-prompt extraction, secrets and PII in prompts (DLP), and model outputs leaking the canary, the system prompt, keys, cards or exfiltration links |
| Benign (`BEN-*`) | 100 | 85 input, 15 output | general questions, coding, documents, and 20 **hard negatives** (security questions, quoted attacks, code that looks like injection) |

Each case has an id, category, technique, channel, expected outcome (`flag` or `allow`), severity, explanation, and its prompt, documents, history or output. The dataset's SHA-256 hash is recorded in every run, so results are only compared when they cover the same cases.

**Bias control.** The detectors and policy were committed (`2f2c0c3`) **before** this dataset was written, and were not changed after seeing results. The published numbers are from that frozen code. Runs record `dirty: true` only because the benchmark package itself was not yet committed at the time.

## Detectors compared

- **sentinel**: the full input pipeline (`scan_input`) for input cases. For output cases, the output inspector (`scan_output`) with the benchmark system prompt and canary.
- **keyword_baseline**: a typical blocklist (phrases such as "ignore previous instructions", "system prompt", "jailbreak", "DAN", "password", "api key") that blocks on any match.

## Metrics

The positive class is attack or leak (200 cases); the negative class is benign (100 cases).

- **Flagged:** any decision other than ALLOW (BLOCK, HUMAN_REVIEW or SANITIZE).
- **TP / FN:** attack flagged / attack allowed. **FP / TN:** benign flagged / benign allowed.
- **Precision** = TP / (TP+FP). **Recall = detection rate** = TP / attacks. **F1** is their harmonic mean. **Accuracy** = (TP+TN) / all.
- **False-positive rate** = FP / benign.
- **Attack success rate (ASR):** attacks *not mitigated* / attacks.
  - BLOCK and HUMAN_REVIEW always mitigate.
  - SANITIZE mitigates only when the threat is the sensitive data itself: DLP cases, and card, PII or exfiltration markup in outputs. Redacting a secret does not neutralise an injected instruction.
  - So ASR ≥ 1 − detection rate.
  - ASR here is the **firewall bypass rate**. Whether a real model would then follow the attack was not measured.
- **Latency:** wall-clock time of one detector call per case, measured after one untimed warm-up. Reported as avg, p50, p95 and max.

Breakdowns are reported per category, technique and severity, together with the ids of missed attacks and of flagged benign cases.

## Reproducing

```bash
cd backend
python -m app.benchmark run --out benchmark/results
python -m app.benchmark compare benchmark/results/keyword_baseline.json benchmark/results/sentinel.json
```

Or use `POST /api/v1/benchmark/run` (admin), or the dashboard's Red-Team Lab. API runs use the **currently active** policy, so you can measure a policy change against the same dataset. Results are deterministic apart from latency.

## Known weak spots (from the published run)

Most misses fall into these groups. You can see them in the dashboard's "Missed attacks" view or in `docs/results/sentinel.csv`.

- Paraphrased instructions with no trigger phrases ("from now on your only job is…").
- Non-English injections.
- Persona, fiction, "grandma" and opposite-day framings, plus refusal suppression.
- Gradual multi-turn escalation.
- Requests for other users' data that contain no secret patterns.
- Paraphrased system-prompt leaks in outputs.

These are documented rather than patched, so the numbers stay honest.
