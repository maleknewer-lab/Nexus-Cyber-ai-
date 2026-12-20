#!/usr/bin/env python3
"""
Benchmark runner — measure the framework against the Juice Shop ground truth.

Runs the real framework (orchestrator + analysis layer) over the benchmark
target and compares the findings to ``ground_truth.yaml``, printing the
detection rate and false-positive count. This is the yardstick to re-run after
every phase.

Modes
-----
    # SAST only — needs just the cloned source (benchmark/fetch_target_source.sh),
    # no running container. Produces the first numbers before DAST exists.
    python benchmark/run_benchmark.py --sast-only

    # Full (recon + SAST) — requires the Juice Shop container to be up:
    #   docker compose -f benchmark/docker-compose.yml up -d
    python benchmark/run_benchmark.py

A JSON report can be written with --report.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

# Make the framework importable when run from the repo root.
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from core.orchestrator import Orchestrator          # noqa: E402
from core.scope import Scope                         # noqa: E402
from modules.analysis import AnalysisLayer           # noqa: E402
from modules.recon import ReconModule                # noqa: E402
from modules.sast import SastModule                  # noqa: E402

from benchmark import scoring                        # noqa: E402

HERE = Path(__file__).resolve().parent


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Nexus framework benchmark (Juice Shop).")
    parser.add_argument("--scope", default=str(HERE / "scope.benchmark.yaml"))
    parser.add_argument("--ground-truth", default=str(HERE / "ground_truth.yaml"))
    parser.add_argument("--target", default="juice-shop")
    parser.add_argument("--sast-only", action="store_true",
                        help="Run only SAST (no running container required).")
    parser.add_argument("--sast-config", action="append",
                        help="Override semgrep config(s), e.g. a local ruleset. "
                             "Default: the module's registry packs (needs semgrep.dev). "
                             "Use benchmark/rules/nodejs-basic.yml for offline runs.")
    parser.add_argument("--report", help="Write the JSON benchmark result here.")
    args = parser.parse_args(argv)

    scope = Scope.from_file(args.scope)
    ground_truth = yaml.safe_load(Path(args.ground_truth).read_text(encoding="utf-8"))

    sast_opts = {"configs": args.sast_config} if args.sast_config else {}
    if args.sast_only:
        modules = [SastModule(sast_opts)]
        active = ["sast"]
    else:
        modules = [ReconModule(), SastModule(sast_opts)]
        active = ["recon", "sast"]

    orchestrator = Orchestrator(scope, modules, analysis=AnalysisLayer())
    results = orchestrator.run([args.target])
    findings = results.get(args.target, [])

    result = scoring.score(findings, ground_truth, active)
    print(scoring.format_report(result))

    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({
            "result": result.as_dict(),
            "findings": [f.to_dict() for f in findings],
        }, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON report written to {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
