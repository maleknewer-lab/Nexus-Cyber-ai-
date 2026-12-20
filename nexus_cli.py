#!/usr/bin/env python3
"""
Nexus Cyber-AI — command-line entry point.

Reads a scope file, builds the module pipeline, and runs the orchestrator over
the requested (or all) authorized targets, then prints a summary and optionally
writes a JSON report.

Examples
--------
    # List the targets declared in a scope file (no scanning).
    python nexus_cli.py --scope scope/scope.example.yaml --list

    # Run recon over every authorized target and save a JSON report.
    python nexus_cli.py --scope scope/scope.yaml --report out/findings.json

    # Run recon over one named target only.
    python nexus_cli.py --scope scope/scope.yaml --target xpark-staging

Nothing is scanned unless the scope file has `authorized: true` and the target
is explicitly listed. Point this only at assets you own and are permitted to test.
"""

from __future__ import annotations

import argparse
import logging
import sys

from core.orchestrator import Orchestrator
from core.scope import Scope, ScopeError
from modules.analysis import AnalysisLayer
from modules.recon import ReconModule
from modules.sast import SastModule
from reporting import reporter


def build_modules(args: argparse.Namespace):
    """Assemble the ordered module pipeline. New phases append here."""
    recon_opts = {}
    if args.timeout:
        recon_opts["timeout"] = args.timeout
    if args.ports:
        recon_opts["ports"] = args.ports

    sast_opts = {}
    if args.semgrep_config:
        sast_opts["configs"] = args.semgrep_config

    return [
        ReconModule(recon_opts),
        SastModule(sast_opts),
        # Phase 3+: DastModule() slots in here.
    ]


def build_analysis(args: argparse.Namespace):
    if args.no_analysis:
        return None
    return AnalysisLayer(suppress_rules=args.suppress_rule or None)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="nexus",
        description="Nexus Cyber-AI — assisted pentest framework for self-owned assets.",
    )
    parser.add_argument("--scope", required=True, help="Path to scope.yaml")
    parser.add_argument("--target", action="append", dest="targets",
                        help="Target name to scan (repeatable). Default: all in scope.")
    parser.add_argument("--list", action="store_true",
                        help="List authorized targets from the scope and exit.")
    parser.add_argument("--report", help="Write the JSON findings report to this path.")
    parser.add_argument("--timeout", type=float, help="HTTP timeout for recon (seconds).")
    parser.add_argument("--ports", help="Override nmap port list for network targets.")
    parser.add_argument("--semgrep-config", action="append",
                        help="Override semgrep config (repeatable), e.g. p/nodejs.")
    parser.add_argument("--suppress-rule", action="append",
                        help="Rule id to mark as false positive (repeatable).")
    parser.add_argument("--no-analysis", action="store_true",
                        help="Skip the analysis layer (raw findings).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        scope = Scope.from_file(args.scope)
    except ScopeError as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2

    if args.list:
        print(f"Engagement: {scope.engagement}  (authorized={scope.authorized})")
        if not scope.targets:
            print("  (no targets declared)")
        for name, target in scope.targets.items():
            print(f"  - {name} [{target.type.value}] "
                  f"hosts={target.hosts} urls={target.urls}")
        return 0

    if not scope.authorized:
        print("Refusing to run: scope.yaml does not set `authorized: true`.",
              file=sys.stderr)
        return 3

    orchestrator = Orchestrator(scope, build_modules(args), analysis=build_analysis(args))
    try:
        results = orchestrator.run(args.targets)
    except ScopeError as exc:
        print(f"Scope violation (aborted): {exc}", file=sys.stderr)
        return 3

    print(reporter.summary(results))
    if args.report:
        path = reporter.write_json(results, args.report)
        print(f"\nJSON report written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
