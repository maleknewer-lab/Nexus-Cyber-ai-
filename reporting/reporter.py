"""
Minimal reporter for phase 1.

Turns the orchestrator's ``{target_name: [Finding, ...]}`` result into:
  * a JSON document (the canonical, machine-readable artifact), and
  * a short human-readable console summary grouped by severity.

Later phases replace/extend this with OWASP-structured Markdown/HTML output and
a persistent Knowledge Base; the unified Finding schema keeps that change
localized to this layer.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from core.finding import Finding, FindingStatus, Severity


def to_json(results: Dict[str, List[Finding]], indent: int = 2) -> str:
    payload = {
        target: [f.to_dict() for f in findings]
        for target, findings in results.items()
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False)


def write_json(results: Dict[str, List[Finding]], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_json(results), encoding="utf-8")
    return path


def summary(results: Dict[str, List[Finding]]) -> str:
    lines: List[str] = []
    severities = list(Severity)[::-1]  # critical first
    grand_total = 0
    for target, findings in results.items():
        lines.append(f"\nTarget: {target}  ({len(findings)} finding(s))")
        counts = {sev: 0 for sev in Severity}
        for f in findings:
            counts[f.severity] += 1
        grand_total += len(findings)
        for sev in severities:
            if counts[sev]:
                lines.append(f"  {sev.value.upper():<9} {counts[sev]}")
        for f in sorted(findings, key=lambda x: x.severity.rank, reverse=True):
            loc = f" @ {f.location}" if f.location else ""
            flag = "" if f.status == FindingStatus.OPEN else f" ({f.status.value})"
            lines.append(f"    [{f.severity.value}] {f.title}{loc}{flag}")
    lines.append(f"\nTotal findings across all targets: {grand_total}")
    return "\n".join(lines)
