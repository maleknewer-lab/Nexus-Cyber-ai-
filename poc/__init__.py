"""
Proof-of-Concept (PoC) generation.

Given a :class:`~core.finding.Finding` produced and verified by the scanning
modules (SAST / SCA / DAST / AUTHZ), this package turns it into a concrete,
runnable *demonstration* of the weakness — a ready HTTP request for SQL
injection / XSS / IDOR / SSRF, or a small script — so the owner can see the
vulnerability in action and confirm the fix.

Two strict safety properties hold here, by construction:

1. **Generation is always safe.** Building a PoC touches nothing: it is a pure
   transformation of a finding into text. No request is ever sent and no file is
   ever read while generating.

2. **Execution is local-only and fail-closed.** A PoC is *run* only when the
   caller explicitly asks for it (a flag) AND the target is a local copy you
   own — a loopback host (127.0.0.1 / localhost / ::1) or a target marked
   ``is_local: true`` in scope.yaml whose host resolves to a loopback/private
   address. Against anything else, :mod:`poc.runner` refuses to send a single
   byte. Only HTTP PoCs are ever executed; generated scripts are shown as text
   for the owner to run by hand on their own copy.

The design is type-driven and extensible: new vulnerability classes get a new
generator in :mod:`poc.generators` without touching the pipeline.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from core.finding import Finding
from poc.generators import classify, generate
from poc.poc import WARNING_AR, Poc
from poc.runner import PocSafetyError, is_local_target, run_poc

__all__ = [
    "Poc",
    "WARNING_AR",
    "PocSafetyError",
    "classify",
    "generate",
    "annotate",
    "annotate_results",
    "is_local_target",
    "run_poc",
]


def annotate(findings: List[Finding]) -> int:
    """
    Attach a generated PoC to every finding that has one.

    The PoC is stored as a plain dict under ``finding.evidence["poc"]`` so it
    flows, unchanged, into the JSON report, the HTML report and the web UI
    (which all read ``evidence``). Diagnostic/informational findings and types
    with no generator are left untouched. Returns the number annotated.

    This never sends a request or reads a file — generation is pure.
    """
    count = 0
    for finding in findings:
        if "poc" in finding.evidence:
            continue
        poc = generate(finding)
        if poc is not None:
            finding.evidence["poc"] = poc.to_dict()
            count += 1
    return count


def annotate_results(results: Dict[str, List[Finding]]) -> int:
    """Annotate every finding across a ``{target: [Finding, ...]}`` result map."""
    return sum(annotate(findings) for findings in results.values())


def run_results(results: Dict[str, List[Finding]], scope, allow_run: bool = False) -> int:
    """
    Execute the runnable PoCs attached to ``results`` — local-only, fail-closed.

    For each finding that already carries a PoC, the PoC is reconstructed, run
    through :func:`poc.runner.run_poc` (which enforces the local-only gate), and
    its ``run`` result stored back on ``finding.evidence["poc"]``. The target is
    resolved from ``scope``; an unknown target is skipped safely. Returns the
    number of PoCs that were actually sent.
    """
    ran = 0
    for target_name, findings in results.items():
        target = scope.targets.get(target_name)
        for finding in findings:
            data = finding.evidence.get("poc")
            if not isinstance(data, dict):
                continue
            poc = Poc.from_dict(data)
            if target is None:
                poc.run = {"status": "refused",
                           "detail": f"الهدف {target_name!r} غير موجود في النطاق."}
            else:
                result = run_poc(poc, target, scope, allow_run=allow_run)
                if result.get("status") == "ran":
                    ran += 1
            finding.evidence["poc"] = poc.to_dict()
    return ran
