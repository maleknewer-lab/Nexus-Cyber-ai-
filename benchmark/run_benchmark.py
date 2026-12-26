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
    # no running container.
    python benchmark/run_benchmark.py --sast-only

    # Static: SAST + route checks + dependency scan (SCA needs npm and/or osv-scanner and
    # access to their advisory databases), still no running container.
    python benchmark/run_benchmark.py --modules sast,authz,sca

    # Full (recon + SAST + SCA + DAST) — requires the Juice Shop container:
    #   docker compose -f benchmark/docker-compose.yml up -d
    python benchmark/run_benchmark.py --dast-active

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
from core.proc import use_env_tools                # noqa: E402
from core.scope import Scope                         # noqa: E402
from modules.analysis import AnalysisLayer           # noqa: E402
from modules.authz import AuthzModule                # noqa: E402
from modules.dast import DastModule                  # noqa: E402
from modules.finance import FinanceModule            # noqa: E402
from modules.recon import ReconModule                # noqa: E402
from modules.sast import SastModule                  # noqa: E402
from modules.sca import ScaModule                    # noqa: E402

import poc as poc_gen                                 # noqa: E402
from benchmark import scoring                        # noqa: E402

HERE = Path(__file__).resolve().parent

#: Modules that judge the source code; their findings have a verdict each.
STATIC = {"sast", "authz", "finance"}
ALL_MODULES = ("recon", "sast", "authz", "finance", "sca", "dast")


def build_modules(names, sast_config=None, dast_active=False):
    """Instantiate the named modules in pipeline order."""
    factories = {
        "recon": lambda: ReconModule(),
        "sast": lambda: SastModule({"configs": sast_config} if sast_config else {}),
        "authz": lambda: AuthzModule(),
        "finance": lambda: FinanceModule(),
        "sca": lambda: ScaModule(),
        "dast": lambda: DastModule({"active": dast_active}),
    }
    unknown = set(names) - set(factories)
    if unknown:
        raise SystemExit(f"Unknown module(s): {sorted(unknown)}; choose from {list(ALL_MODULES)}")
    ordered = [n for n in ALL_MODULES if n in names]
    return [factories[n]() for n in ordered], ordered


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Nexus framework benchmark (Juice Shop).")
    parser.add_argument("--scope", default=str(HERE / "scope.benchmark.yaml"))
    parser.add_argument("--ground-truth", default=str(HERE / "ground_truth.yaml"))
    parser.add_argument("--reviewed", default=str(HERE / "reviewed_findings.yaml"),
                        help="Verdicts on single findings, for the precision.")
    parser.add_argument("--known", default=str(HERE / "known_weaknesses.yaml"),
                        help="Weaknesses known to be in the target, for the recall per weakness.")
    parser.add_argument("--target", default="juice-shop")
    parser.add_argument("--modules", default=",".join(ALL_MODULES),
                        help="Comma-separated modules to run (default: all = "
                             "recon,sast,authz,finance,sca,dast). recon and dast need the running container.")
    parser.add_argument("--sast-only", action="store_true",
                        help="Shortcut for --modules sast (no running container required).")
    parser.add_argument("--dast-active", action="store_true",
                        help="Let DAST run ZAP's active scan (the benchmark scope opts in).")
    parser.add_argument("--sast-config", action="append",
                        help="Override semgrep config(s), e.g. a local ruleset. "
                             "Default: the bundled rules plus registry packs "
                             "(those need semgrep.dev and are skipped without it).")
    parser.add_argument("--run-poc", action="store_true",
                        help="After scanning, run each runnable PoC against the LOCAL copy, judge "
                             "the response, and auto-suppress findings the app handled safely. "
                             "Fail-closed: only loopback / is_local targets are touched. Meaningful "
                             "with a running container (DAST findings carry a URL to replay).")
    parser.add_argument("--report", help="Write the JSON benchmark result here.")
    args = parser.parse_args(argv)
    use_env_tools()

    scope = Scope.from_file(args.scope)
    ground_truth = yaml.safe_load(Path(args.ground_truth).read_text(encoding="utf-8"))

    names = ["sast"] if args.sast_only else [m.strip() for m in args.modules.split(",") if m.strip()]
    modules, active = build_modules(names, args.sast_config, args.dast_active)

    orchestrator = Orchestrator(scope, modules, analysis=AnalysisLayer())
    results = orchestrator.run([args.target])

    verification = None
    if args.run_poc:
        # Generate, run locally (fail-closed), judge, and auto-suppress rejected.
        verification = poc_gen.verify_results(results, scope, allow_run=True, auto_suppress=True)

    findings = results.get(args.target, [])

    result = scoring.score(findings, ground_truth, active)
    print(scoring.format_report(result))
    if verification is not None:
        print(scoring.format_verification(scoring.verification_counts(findings)))
    reviewed = yaml.safe_load(Path(args.reviewed).read_text(encoding="utf-8"))
    code_path = scope.authorize(args.target).code_path or ""
    # Advisories about packages come from a database; nobody reviews them one by one.
    static = [f for f in findings if f.source_module in STATIC]
    precision = scoring.precision(static, reviewed, code_path)
    if STATIC <= set(active):
        precision.lost = scoring.lost(static, reviewed, code_path)
    print(scoring.format_precision(precision))
    known = yaml.safe_load(Path(args.known).read_text(encoding="utf-8"))
    recall = {name: scoring.recall(static, known[name], code_path) for name in ("tagged", "other")}
    for name, r in recall.items():
        print(scoring.format_recall(name, r))

    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({
            "result": result.as_dict(),
            "precision": precision.as_dict(),
            "recall": {name: r.as_dict() for name, r in recall.items()},
            "verification": scoring.verification_counts(findings) if verification else None,
            "findings": [f.to_dict() for f in findings],
        }, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON report written to {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
