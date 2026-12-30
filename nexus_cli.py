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

    # Run every module (recon, SAST, AUTHZ, FINANCE, SCA, DAST) over all authorized targets.
    python nexus_cli.py --scope scope/scope.yaml --report out/findings.json

    # Run over one named target only.
    python nexus_cli.py --scope scope/scope.yaml --target xpark-staging

    # A formatted HTML report, compared with the previous scan of the same targets.
    python nexus_cli.py --scope scope/scope.yaml --html out/report.html

    # Static only (no traffic to the running app): skip recon + DAST.
    python nexus_cli.py --scope scope/scope.yaml --skip-module recon --skip-module dast

    # Include ZAP's active scan for targets that opt in via allow_active_scan.
    python nexus_cli.py --scope scope/scope.yaml --dast-active

Nothing is scanned unless the scope file has `authorized: true` and the target
is explicitly listed. Point this only at assets you own and are permitted to test.

Every scan is added to the scan history; see ``nexus_history.py`` to list and
compare scans and to mark false positives.
"""

from __future__ import annotations

import argparse
import logging
import sys

from core.history import ScanHistory, ScanRecord, utc_now
from core.orchestrator import Orchestrator
from core.proc import use_env_tools
from core.scope import Scope, ScopeError
from core.suppressions import SuppressionStore
from modules.analysis import AnalysisLayer
from modules.authz import AuthzModule
from modules.dast import DastModule
from modules.finance import FinanceModule
from modules.recon import ReconModule
from modules.sast import SastModule
from modules.sca import ScaModule
import poc as poc_gen
from reporting import html_report, reporter
from reporting.scan_view import AUTO, NONE, load_view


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

    sca_opts = {}
    if args.sca_tool:
        sca_opts["tools"] = args.sca_tool

    dast_opts = {"active": args.dast_active}
    if args.dast_tool:
        dast_opts["tools"] = args.dast_tool
    if args.nuclei_templates:
        dast_opts["nuclei_templates"] = args.nuclei_templates

    pipeline = [
        ("recon", ReconModule(recon_opts)),
        ("sast", SastModule(sast_opts)),
        ("authz", AuthzModule()),
        ("finance", FinanceModule()),
        ("sca", ScaModule(sca_opts)),
        ("dast", DastModule(dast_opts)),
    ]
    skip = set(args.skip_module or ())
    return [module for name, module in pipeline if name not in skip]


def build_analysis(args: argparse.Namespace):
    if args.no_analysis:
        return None
    return AnalysisLayer(suppress_rules=args.suppress_rule or None,
                         suppressions=SuppressionStore(args.data_dir))


def build_parser() -> argparse.ArgumentParser:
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
    parser.add_argument("--html", help="Write the HTML report to this path.")
    parser.add_argument("--no-history", action="store_true",
                        help="Do not record this scan in the history or compare it.")
    parser.add_argument("--data-dir",
                        help="Folder of the scan history and false-positive marks. Default: "
                             "$NEXUS_DATA_DIR or ~/.nexus-cyber-ai.")
    parser.add_argument("--timeout", type=float, help="HTTP timeout for recon (seconds).")
    parser.add_argument("--ports", help="Override nmap port list for network targets.")
    parser.add_argument("--semgrep-config", action="append",
                        help="Override semgrep config (repeatable), e.g. p/nodejs. Default: the "
                             "bundled rules (nexus-nodejs) plus registry packs.")
    parser.add_argument("--sca-tool", action="append", choices=["npm-audit", "osv-scanner"],
                        help="Restrict SCA to these tools (repeatable). Default: both.")
    parser.add_argument("--dast-tool", action="append", choices=["zap", "nuclei"],
                        help="Restrict DAST to these tools (repeatable). Default: both.")
    parser.add_argument("--dast-active", action="store_true",
                        help="Run ZAP's ACTIVE scan (attack payloads). Only applies to "
                             "targets with `allow_active_scan: true` in scope.yaml.")
    parser.add_argument("--nuclei-templates", action="append",
                        help="nuclei template path/dir to use (repeatable).")
    parser.add_argument("--skip-module", action="append",
                        choices=["recon", "sast", "authz", "finance", "sca", "dast"],
                        help="Skip a module (repeatable), e.g. --skip-module dast.")
    parser.add_argument("--suppress-rule", action="append",
                        help="Rule id to mark as false positive (repeatable).")
    parser.add_argument("--no-analysis", action="store_true",
                        help="Skip the analysis layer (raw findings).")
    parser.add_argument("--no-poc", action="store_true",
                        help="Do not generate proof-of-concept (PoC) exploits for findings.")
    parser.add_argument("--no-auto-suppress", action="store_true",
                        help="Keep findings a local PoC rejected as open "
                             "(by default they are auto-marked false positive).")
    parser.add_argument("--run-poc", action="store_true",
                        help="Execute runnable PoCs — ONLY against local copies "
                             "(loopback host or `is_local: true` in scope.yaml). "
                             "Fail-closed: refused on any non-local target.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    use_env_tools()
    # Some titles are Arabic, and a Windows console cannot always print them.
    sys.stdout.reconfigure(errors="replace")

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
            active = "  active-scan=allowed" if target.allow_active_scan else ""
            print(f"  - {name} [{target.type.value}] "
                  f"hosts={target.hosts} urls={target.urls}{active}")
        return 0

    if not scope.authorized:
        print("Refusing to run: scope.yaml does not set `authorized: true`.",
              file=sys.stderr)
        return 3

    modules = build_modules(args)
    orchestrator = Orchestrator(scope, modules, analysis=build_analysis(args))
    record = ScanRecord(
        engagement=scope.engagement, targets=args.targets or list(scope.targets),
        modules=[m.name for m in modules], active=args.dast_active)
    try:
        results = orchestrator.run(args.targets)
    except ScopeError as exc:
        print(f"Scope violation (aborted): {exc}", file=sys.stderr)
        return 3

    if not args.no_poc:
        made = poc_gen.annotate_results(results)
        if made:
            print(f"Generated {made} proof-of-concept (PoC) exploit(s).")
        if args.run_poc:
            summary = poc_gen.verify_results(
                results, scope, allow_run=True, auto_suppress=not args.no_auto_suppress)
            print(f"Ran {summary['ran']} PoC(s) against local targets "
                  "(non-local targets refused, fail-closed).")
            print(f"Verification: {summary['confirmed']} confirmed, "
                  f"{summary['rejected']} rejected, "
                  f"{summary['unverifiable']} unverifiable, "
                  f"{summary['not_run']} not run.")
            if summary.get("auto_suppressed"):
                print(f"Auto-suppressed {summary['auto_suppressed']} finding(s) "
                      "rejected by local verification.")
    elif args.run_poc:
        print("--run-poc ignored because --no-poc disabled PoC generation.", file=sys.stderr)

    print(reporter.summary(results))
    for runs in orchestrator.tool_runs.values():
        for run in runs:
            print("  " + ", ".join(f"{key}: {value}" for key, value in run.items()))
    if args.report:
        path = reporter.write_json(results, args.report)
        print(f"\nJSON report written to {path}")

    record.finished_at = utc_now()
    record.results = results
    record.coverage, record.failed_steps = orchestrator.coverage, orchestrator.failed
    record.tool_runs = orchestrator.tool_runs
    history = ScanHistory(args.data_dir)
    if not args.no_history:
        try:
            history.save(record)
            print(f"\nScan recorded as {record.id}")
        except OSError as exc:
            print(f"Could not record the scan: {exc}", file=sys.stderr)
    if args.html:
        view = load_view(history, SuppressionStore(args.data_dir), record,
                         NONE if args.no_history else AUTO)
        path = reporter.write_text(html_report.render(view), args.html)
        print(f"HTML report written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
