#!/usr/bin/env python3
"""
Nexus Cyber-AI — scan history: list, compare and report on recorded scans, and
manage false-positive marks. Nothing here scans anything.

    python nexus_history.py list
    python nexus_history.py report SCAN --output out/report.html
    python nexus_history.py report SCAN --base OLDER_SCAN --output out/report.html
    python nexus_history.py diff OLDER_SCAN SCAN
    python nexus_history.py findings SCAN                 # shows fingerprints
    python nexus_history.py mark SCAN FINGERPRINT --reason "input is a constant"
    python nexus_history.py marks
    python nexus_history.py unmark FINGERPRINT

SCAN is an id from ``list``, or ``latest``.
"""

from __future__ import annotations

import argparse
import sys

from core.fingerprint import fingerprint, is_diagnostic
from core.history import ScanDiff, ScanHistory, ScanRecord, is_active
from core.suppressions import SuppressionStore
from reporting import html_report, reporter
from reporting.scan_view import AUTO, NONE, load_view


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nexus-history", description="Nexus Cyber-AI scan history.")
    parser.add_argument("--data-dir", help="Default: $NEXUS_DATA_DIR or ~/.nexus-cyber-ai.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List recorded scans, newest first.")
    p = sub.add_parser("report", help="Write the HTML report of a scan.")
    p.add_argument("scan")
    p.add_argument("--output", "-o", required=True)
    p.add_argument("--base", default=AUTO,
                   help="Scan to compare with, or 'none'. Default: the previous one of the same targets.")
    p = sub.add_parser("diff", help="Compare two scans.")
    p.add_argument("base")
    p.add_argument("scan")
    p = sub.add_parser("findings", help="List a scan's findings with their fingerprints.")
    p.add_argument("scan")
    p = sub.add_parser("mark", help="Mark a finding as false positive, also for later scans.")
    p.add_argument("scan")
    p.add_argument("fingerprint")
    p.add_argument("--reason", default="")
    sub.add_parser("marks", help="List false-positive marks.")
    p = sub.add_parser("unmark", help="Remove a false-positive mark.")
    p.add_argument("fingerprint")
    return parser


def run(args: argparse.Namespace) -> None:
    history, marks = ScanHistory(args.data_dir), SuppressionStore(args.data_dir)

    def scan_id(name: str) -> str:
        if name == "latest":
            scans = history.list()
            if not scans:
                raise KeyError("latest (the history is empty)")
            return scans[0]["id"]
        return name

    def load(name: str) -> ScanRecord:
        return history.load(scan_id(name))

    if args.command == "list":
        for meta in history.list():
            counts = ", ".join(f"{k}={v}" for k, v in meta.get("counts", {}).items()) or "no findings"
            print(f"{meta['id']}  {meta['state']:<8} {','.join(meta['targets'])}  "
                  f"[{','.join(meta['modules'])}]  {counts}")
    elif args.command == "report":
        base = args.base if args.base in (AUTO, NONE) else scan_id(args.base)
        view = load_view(history, marks, load(args.scan), base)
        print(f"HTML report written to {reporter.write_text(html_report.render(view), args.output)}")
    elif args.command == "diff":
        diff = load_view(history, marks, load(args.scan), scan_id(args.base)).diff
        for name in ScanDiff.BUCKETS:
            members = getattr(diff, name)
            print(f"{name.replace('_', ' ')}: {len(members)}")
            if name != "persisting":
                for f in members:
                    print(f"    [{f.severity.value}] {f.title}" + (f" @ {f.location}" if f.location else ""))
        if diff.first_checked:
            print(f"not covered by the older scan: {', '.join(diff.first_checked)}")
    elif args.command == "findings":
        for f in load_view(history, marks, load(args.scan), NONE).record.findings:
            if not is_diagnostic(f):
                flag = "" if is_active(f) else f" ({f.status.value})"
                print(f"{fingerprint(f)}  [{f.severity.value}] {f.title}"
                      + (f" @ {f.location}" if f.location else "") + flag)
    elif args.command == "mark":
        mark = marks.add(args.fingerprint, load(args.scan).findings, args.reason)
        print(f"Marked as false positive: {mark['title']}")
    elif args.command == "marks":
        for fp, mark in marks.all().items():
            print(f"{fp}  {mark.get('target')}: {mark.get('title')}  {mark.get('reason') or ''}".rstrip())
    elif args.command == "unmark":
        marks.remove(args.fingerprint)
        print("Mark removed.")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    # Findings can hold any character; a Windows console cannot always print it.
    sys.stdout.reconfigure(errors="replace")
    try:
        run(args)
    except KeyError as exc:
        print(f"Not found: {exc.args[0]}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
