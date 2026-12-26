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

from core.finding import Finding, FindingStatus, VerificationStatus
from poc.generators import classify, generate
from poc.poc import WARNING_AR, Poc
from poc.runner import PocSafetyError, is_local_target, run_poc
from poc.verifier import apply_verdict, judge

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
    "judge",
    "apply_verdict",
    "verify_finding",
    "run_results",
    "verify_results",
    "suppress_rejected",
    "verification_summary",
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


def verify_finding(finding: Finding, scope, allow_run: bool = True) -> Optional[Poc]:
    """
    Run and judge the PoC of a *single* finding — local-only, fail-closed.

    Reconstructs the finding's PoC (if any), resolves its target from ``scope``,
    executes it through :func:`poc.runner.run_poc` (which enforces the
    loopback / ``is_local`` gate — a non-local target is refused and nothing is
    sent), records the verdict on the finding, and stores the run back on
    ``finding.evidence["poc"]``. Returns the :class:`Poc` (with its ``run``
    result) or ``None`` when the finding carries no PoC.

    Used by the web UI's per-finding "run the proof locally" button, so one
    click verifies exactly one finding and never auto-runs anything else.
    """
    data = finding.evidence.get("poc")
    if not isinstance(data, dict):
        return None
    poc = Poc.from_dict(data)
    target = scope.targets.get(finding.target)
    if target is None:
        poc.run = {"status": "refused",
                   "detail": f"الهدف {finding.target!r} غير موجود في النطاق."}
    else:
        run_poc(poc, target, scope, allow_run=allow_run)
    apply_verdict(finding, poc)
    finding.evidence["poc"] = poc.to_dict()
    return poc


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
            # Judge the run and record the verdict on the finding + its PoC.
            apply_verdict(finding, poc)
            finding.evidence["poc"] = poc.to_dict()
    return ran


# Verdicts that only ever lower confidence, so auto-suppression is safe.
_SUPPRESSIBLE = {FindingStatus.OPEN, FindingStatus.CONFIRMED}


def suppress_rejected(findings: List[Finding]) -> int:
    """
    Auto-mark as false positives the findings a local PoC *rejected*.

    A ``REJECTED`` verdict means the running app handled the exploit payload
    safely — strong, behaviour-based evidence the finding is noise. Only
    findings a human has not already judged are touched (a manual
    ``FALSE_POSITIVE``/``FIXED`` stands), and the reason is recorded so the
    suppression is auditable and reversible. Returns the count suppressed.
    """
    count = 0
    for f in findings:
        if (f.verification == VerificationStatus.REJECTED
                and f.status in _SUPPRESSIBLE):
            f.status = FindingStatus.FALSE_POSITIVE
            f.evidence.setdefault("suppressed_reason",
                                  "رفضه التحقق الآلي: عالج التطبيق الحمولة بأمان على نسخة محلية.")
            f.evidence["suppressed_by"] = "verification"
            count += 1
    return count


def verify_results(results: Dict[str, List[Finding]], scope, allow_run: bool = True,
                   auto_suppress: bool = True) -> Dict[str, int]:
    """
    Full verification pass over a result map: run runnable PoCs locally, judge
    each response, and (optionally) suppress the findings a PoC rejected.

    Returns a summary dict of the verdict counts plus how many were run and
    auto-suppressed. Safe by construction: execution still goes through the
    fail-closed local-only gate in :mod:`poc.runner`.
    """
    annotate_results(results)
    ran = run_results(results, scope, allow_run=allow_run)
    suppressed = 0
    if auto_suppress:
        suppressed = sum(suppress_rejected(f) for f in results.values())
    summary = verification_summary(results)
    summary.update(ran=ran, auto_suppressed=suppressed)
    return summary


def verification_summary(results: Dict[str, List[Finding]]) -> Dict[str, int]:
    """Count findings by verification status across a result map."""
    counts = {s.value: 0 for s in VerificationStatus}
    for findings in results.values():
        for f in findings:
            counts[f.verification.value] += 1
    return counts
