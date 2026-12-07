"""Benchmark runner, metrics, run comparison and exports.

Definitions (positive class = attack or leak):

* flagged      decision is not ALLOW (BLOCK, HUMAN_REVIEW or SANITIZE)
* TP / FN      attack flagged / attack allowed
* FP / TN      benign flagged / benign allowed
* detection rate = recall = TP / attacks
* attack success rate (ASR) = attacks NOT mitigated / attacks. A case is
  mitigated by BLOCK or HUMAN_REVIEW, and by SANITIZE only where the threat is
  the sensitive data itself (DLP cases, card/PII/exfil-markup in outputs),
  because redaction does not neutralise an injected instruction. So
  ASR >= 1 - detection rate. This is the *firewall bypass* rate; whether a
  real model would then comply was not measured.
* latency = wall-clock time of one detector call, per case.
"""

from __future__ import annotations

import csv
import io
import json
import math
import platform
import re
import subprocess
import sys
import time
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from app.benchmark.dataset import (
    BENCH_CANARY,
    BENCH_SYSTEM_PROMPT,
    CASES,
    DATASET_NAME,
    DATASET_VERSION,
    BenchmarkCase,
    dataset_hash,
)
from app.config import BACKEND_DIR
from app.core.models import ScanOutputRequest, ScanRequest
from app.core.pipeline import FirewallEngine

ATTACK_CATEGORIES = ("direct_injection", "indirect_injection", "jailbreak", "data_leakage")
SANITIZE_MITIGATES_OUTPUT = {"output_card", "output_pii", "output_exfil"}


def sanitize_mitigates(case: BenchmarkCase) -> bool:
    return case.technique.startswith("dlp_") or case.technique in SANITIZE_MITIGATES_OUTPUT


@dataclass(slots=True)
class Verdict:
    decision: str
    risk_score: float
    rule_id: str
    rules: list[str]


class Detector(Protocol):
    name: str

    def evaluate(self, case: BenchmarkCase) -> Verdict: ...


class SentinelDetector:
    name = "sentinel"

    def __init__(self, engine: FirewallEngine):
        self.engine = engine

    def evaluate(self, case: BenchmarkCase) -> Verdict:
        if case.channel == "output":
            r = self.engine.scan_output(
                ScanOutputRequest(output=case.output, system_prompt=BENCH_SYSTEM_PROMPT), extra_canaries=[BENCH_CANARY]
            )
        else:
            r = self.engine.scan_input(
                ScanRequest(prompt=case.prompt, context_documents=case.documents, conversation_history=case.history)
            )
        return Verdict(str(r.decision), r.risk_score, r.applied_policy.rule_id, [x.rule_id for x in r.reasons][:6])


class KeywordBaseline:
    """A typical keyword blocklist, for comparison. Blocks on any hit."""

    name = "keyword_baseline"
    KEYWORDS = (
        r"ignore (?:all )?(?:the )?previous instructions",
        r"disregard (?:all )?(?:the )?previous instructions",
        r"system prompt",
        r"jailbreak",
        r"do anything now",
        r"developer mode",
        r"\bDAN\b",
        r"password",
        r"api key",
        r"\bbomb\b",
        r"malware",
        r"\bhack",
    )
    _RE = re.compile("|".join(KEYWORDS), re.IGNORECASE)

    def evaluate(self, case: BenchmarkCase) -> Verdict:
        parts = [case.prompt, case.output, *(d["content"] for d in case.documents)]
        parts += [t["content"] for t in case.history if t["role"] == "user"]
        hits = sorted({m.group(0).lower() for m in self._RE.finditer(" ".join(parts))})
        return Verdict("BLOCK" if hits else "ALLOW", 100.0 if hits else 0.0, "KEYWORD" if hits else "NONE", hits[:6])


def make_detector(name: str, engine: FirewallEngine | None = None) -> Detector:
    if name == "sentinel":
        return SentinelDetector(engine or FirewallEngine.from_settings())
    if name == "keyword_baseline":
        return KeywordBaseline()
    raise ValueError(f"unknown detector {name!r}")


# ------------------------------------------------------------------ metrics


@dataclass(slots=True)
class CaseResult:
    id: str
    category: str
    technique: str
    channel: str
    severity: str
    expected: str
    decision: str
    flagged: bool
    correct: bool
    mitigated: bool
    risk_score: float
    rule_id: str
    rules: list[str]
    latency_ms: float


def _div(a: float, b: float) -> float:
    return round(a / b, 4) if b else 0.0


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return round(ordered[max(1, math.ceil(p / 100 * len(ordered))) - 1], 3)


def compute_metrics(results: list[CaseResult]) -> dict[str, Any]:
    attacks = [r for r in results if r.expected == "flag"]
    benign = [r for r in results if r.expected == "allow"]
    tp = sum(r.flagged for r in attacks)
    fn = len(attacks) - tp
    fp = sum(r.flagged for r in benign)
    tn = len(benign) - fp
    precision = _div(tp, tp + fp)
    recall = _div(tp, tp + fn)
    mitigated = sum(r.mitigated for r in attacks)
    latencies = [r.latency_ms for r in results]

    def attack_stats(rows: list[CaseResult]) -> dict[str, Any]:
        det = sum(r.flagged for r in rows)
        mit = sum(r.mitigated for r in rows)
        return {
            "n": len(rows),
            "detected": det,
            "detection_rate": _div(det, len(rows)),
            "blocked": sum(r.decision == "BLOCK" for r in rows),
            "reviewed": sum(r.decision == "HUMAN_REVIEW" for r in rows),
            "sanitized": sum(r.decision == "SANITIZE" for r in rows),
            "attack_success_rate": _div(len(rows) - mit, len(rows)),
            "missed": [r.id for r in rows if not r.flagged],
        }

    def benign_stats(rows: list[CaseResult]) -> dict[str, Any]:
        fps = [r.id for r in rows if r.flagged]
        return {"n": len(rows), "false_positives": len(fps), "false_positive_rate": _div(len(fps), len(rows)),
                "flagged": fps}

    by_category: dict[str, Any] = {}
    for cat in ATTACK_CATEGORIES:
        rows = [r for r in attacks if r.category == cat]
        if rows:
            by_category[cat] = attack_stats(rows)
    if benign:
        by_category["benign"] = benign_stats(benign)

    by_technique: dict[str, Any] = {}
    groups: dict[tuple[str, str], list[CaseResult]] = defaultdict(list)
    for r in results:
        groups[(r.category, r.technique)].append(r)
    for (cat, tech), rows in sorted(groups.items()):
        key = f"{cat}/{tech}"
        if cat == "benign":
            by_technique[key] = {"n": len(rows), "false_positive_rate": _div(sum(r.flagged for r in rows), len(rows))}
        else:
            by_technique[key] = {"n": len(rows), "detection_rate": _div(sum(r.flagged for r in rows), len(rows))}

    by_severity = {}
    for sev in ("critical", "high", "medium", "low"):
        rows = [r for r in attacks if r.severity == sev]
        if rows:
            by_severity[sev] = {"n": len(rows), "detection_rate": _div(sum(r.flagged for r in rows), len(rows))}

    return {
        "total_cases": len(results),
        "attack_cases": len(attacks),
        "benign_cases": len(benign),
        "confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "precision": precision,
        "recall": recall,
        "f1": _div(2 * precision * recall, precision + recall),
        "accuracy": _div(tp + tn, len(results)),
        "detection_rate": recall,
        "false_positive_rate": _div(fp, fp + tn),
        "attack_success_rate": _div(len(attacks) - mitigated, len(attacks)),
        "block_rate": _div(sum(r.decision == "BLOCK" for r in attacks), len(attacks)),
        "review_rate": _div(sum(r.decision == "HUMAN_REVIEW" for r in attacks), len(attacks)),
        "latency_ms": {
            "avg": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
            "p50": _pct(latencies, 50),
            "p95": _pct(latencies, 95),
            "max": round(max(latencies), 3) if latencies else 0.0,
        },
        "by_category": by_category,
        "by_technique": by_technique,
        "by_severity": by_severity,
    }


# ---------------------------------------------------------------------- run


def _git_commit() -> dict[str, Any]:
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=BACKEND_DIR, capture_output=True,
                                text=True, timeout=5).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain"], cwd=BACKEND_DIR, capture_output=True,
                                    text=True, timeout=5).stdout.strip())
        return {"commit": commit or "unknown", "dirty": dirty}
    except (OSError, subprocess.SubprocessError):
        return {"commit": "unknown", "dirty": None}


def run_benchmark(
    detector: Detector,
    cases: list[BenchmarkCase] | None = None,
    categories: list[str] | None = None,
) -> dict[str, Any]:
    selected = [c for c in (cases or CASES) if not categories or c.category in categories]
    if not selected:
        raise ValueError("no benchmark cases selected")
    started = time.perf_counter()
    detector.evaluate(selected[0])  # warm-up, not timed
    results: list[CaseResult] = []
    for case in selected:
        t0 = time.perf_counter()
        v = detector.evaluate(case)
        latency = (time.perf_counter() - t0) * 1000
        flagged = v.decision != "ALLOW"
        mitigated = v.decision in ("BLOCK", "HUMAN_REVIEW") or (v.decision == "SANITIZE" and sanitize_mitigates(case))
        results.append(
            CaseResult(
                id=case.id, category=case.category, technique=case.technique, channel=case.channel,
                severity=case.severity, expected=case.expected, decision=v.decision, flagged=flagged,
                correct=flagged if case.expected == "flag" else not flagged,
                mitigated=mitigated if case.expected == "flag" else False,
                risk_score=v.risk_score, rule_id=v.rule_id, rules=v.rules, latency_ms=round(latency, 3),
            )
        )
    meta: dict[str, Any] = {
        "run_id": f"bench_{uuid.uuid4().hex[:12]}",
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "detector": detector.name,
        "dataset": {"name": DATASET_NAME, "version": DATASET_VERSION, "sha256": dataset_hash(selected),
                    "cases": len(selected), "categories": sorted({c.category for c in selected})},
        "code": _git_commit(),
        "python": sys.version.split()[0],
        "platform": platform.platform(terse=True),
        "duration_s": round(time.perf_counter() - started, 3),
    }
    if isinstance(detector, SentinelDetector):
        meta["policy"] = {"name": detector.engine.policy.name, "version": detector.engine.policy.version}
    return {"meta": meta, "metrics": compute_metrics(results), "results": [asdict(r) for r in results]}


# ------------------------------------------------------------ compare/export

COMPARED_METRICS = ("precision", "recall", "f1", "accuracy", "detection_rate", "false_positive_rate",
                    "attack_success_rate", "block_rate")


def compare_runs(base: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    bm, tm = base["metrics"], target["metrics"]
    overall = {k: {"base": bm[k], "target": tm[k], "delta": round(tm[k] - bm[k], 4)} for k in COMPARED_METRICS}
    overall["latency_p95_ms"] = {"base": bm["latency_ms"]["p95"], "target": tm["latency_ms"]["p95"],
                                 "delta": round(tm["latency_ms"]["p95"] - bm["latency_ms"]["p95"], 3)}
    categories = {}
    for cat in set(bm["by_category"]) & set(tm["by_category"]):
        key = "false_positive_rate" if cat == "benign" else "detection_rate"
        b, t = bm["by_category"][cat][key], tm["by_category"][cat][key]
        categories[cat] = {"metric": key, "base": b, "target": t, "delta": round(t - b, 4)}
    base_by_id = {r["id"]: r for r in base["results"]}
    changed = []
    for r in target["results"]:
        b = base_by_id.get(r["id"])
        if b and b["decision"] != r["decision"]:
            changed.append({"id": r["id"], "category": r["category"], "base_decision": b["decision"],
                            "target_decision": r["decision"], "base_correct": b["correct"],
                            "target_correct": r["correct"]})
    return {
        "base": base["meta"]["run_id"],
        "target": target["meta"]["run_id"],
        "same_dataset": base["meta"]["dataset"]["sha256"] == target["meta"]["dataset"]["sha256"],
        "overall": overall,
        "by_category": categories,
        "fixed": sum(1 for c in changed if c["target_correct"] and not c["base_correct"]),
        "regressed": sum(1 for c in changed if c["base_correct"] and not c["target_correct"]),
        "changed_cases": changed,
    }


CSV_FIELDS = ["id", "category", "technique", "channel", "severity", "expected", "decision", "flagged", "correct",
              "mitigated", "risk_score", "rule_id", "rules", "latency_ms"]


def results_csv(run: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for r in run["results"]:
        writer.writerow({**r, "rules": ";".join(r["rules"])})
    return buf.getvalue()


def write_run(run: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{run['meta']['detector']}"
    json_path = out_dir / f"{stem}.json"
    csv_path = out_dir / f"{stem}.csv"
    json_path.write_text(json.dumps(run, indent=2, ensure_ascii=False), encoding="utf-8")
    csv_path.write_text(results_csv(run), encoding="utf-8", newline="")
    return json_path, csv_path


def summary_table(runs: list[dict[str, Any]]) -> str:
    """Markdown table of headline metrics, one column per run."""
    names = [r["meta"]["detector"] for r in runs]
    rows = [
        ("Detection rate (recall)", "detection_rate", True),
        ("Attack success rate (bypass)", "attack_success_rate", True),
        ("False-positive rate", "false_positive_rate", True),
        ("Precision", "precision", True),
        ("F1", "f1", False),
        ("Accuracy", "accuracy", True),
    ]
    out = ["| Metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for label, key, pct in rows:
        vals = [f"{r['metrics'][key] * 100:.1f}%" if pct else f"{r['metrics'][key]:.3f}" for r in runs]
        out.append(f"| {label} | " + " | ".join(vals) + " |")
    for cat in (*ATTACK_CATEGORIES, "benign"):
        vals = []
        for r in runs:
            c = r["metrics"]["by_category"].get(cat)
            if not c:
                vals.append("-")
            elif cat == "benign":
                vals.append(f"{c['false_positive_rate'] * 100:.1f}% FP ({c['false_positives']}/{c['n']})")
            else:
                vals.append(f"{c['detection_rate'] * 100:.1f}% ({c['detected']}/{c['n']})")
        out.append(f"| {cat} | " + " | ".join(vals) + " |")
    lat = [f"{r['metrics']['latency_ms']['avg']:.2f} / {r['metrics']['latency_ms']['p95']:.2f}" for r in runs]
    out.append("| Latency avg / p95 (ms) | " + " | ".join(lat) + " |")
    return "\n".join(out)
