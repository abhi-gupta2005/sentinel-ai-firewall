"""CLI.

    python -m app.benchmark run [--detector sentinel|keyword_baseline|all] [--out DIR]
    python -m app.benchmark compare BASE.json TARGET.json
    python -m app.benchmark export-dataset PATH.jsonl
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.benchmark.dataset import CASES
from app.benchmark.runner import compare_runs, make_detector, run_benchmark, summary_table, write_run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.benchmark")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--detector", default="all", choices=["sentinel", "keyword_baseline", "all"])
    p_run.add_argument("--out", type=Path, default=Path("benchmark/results"))
    p_cmp = sub.add_parser("compare")
    p_cmp.add_argument("base", type=Path)
    p_cmp.add_argument("target", type=Path)
    p_exp = sub.add_parser("export-dataset")
    p_exp.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    if args.cmd == "run":
        names = ["keyword_baseline", "sentinel"] if args.detector == "all" else [args.detector]
        runs = []
        for name in names:
            run = run_benchmark(make_detector(name))
            json_path, csv_path = write_run(run, args.out)
            runs.append(run)
            print(f"{name}: {run['meta']['dataset']['cases']} cases in {run['meta']['duration_s']}s -> {json_path}, {csv_path}")
        print()
        print(summary_table(runs))
        (args.out / "summary.md").write_text(summary_table(runs) + "\n", encoding="utf-8")
    elif args.cmd == "compare":
        base = json.loads(args.base.read_text(encoding="utf-8"))
        target = json.loads(args.target.read_text(encoding="utf-8"))
        print(json.dumps(compare_runs(base, target), indent=2))
    else:
        args.path.parent.mkdir(parents=True, exist_ok=True)
        with args.path.open("w", encoding="utf-8", newline="\n") as fh:
            for case in CASES:
                fh.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")
        print(f"wrote {len(CASES)} cases to {args.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
