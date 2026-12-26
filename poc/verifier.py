"""
Automated verdict on a PoC run — the judge of the verification loop.

After :mod:`poc.runner` has *executed* a runnable PoC against a local copy and
stored the response on ``poc.run``, this module turns that raw response into a
single, defensible verdict:

* **confirmed**     — the response proves the weakness is real.
* **rejected**      — the app handled the PoC payload safely (a strong signal
                      the finding was a false alarm).
* **unverifiable**  — a PoC exists but the response is inconclusive, or the
                      class has no automatic test (SSRF, IDOR, dependency…).
* **not_run**       — no PoC was executed (execution was not enabled).

The judge is **pure** and **evidence-based**: it sends nothing and decides only
from what the PoC already carries — the recorded response and the per-type
:attr:`~poc.poc.Poc.check` rules written alongside each generator. A class with
no ``check`` rules is deliberately reported ``unverifiable`` rather than guessed.

``check`` schema (all keys optional)::

    {
      "confirm_body":   [regex, ...],   # any match in the body  -> confirmed
      "reject_body":    [regex, ...],   # any match in the body  -> rejected
      "confirm_status": [301, 302, ...],# response code in list  -> confirmed
      "confirm_header": {"name": "location", "regex": "..."},  # -> confirmed
      "reject_header":  {"name": "location", "regex": "..."},  # -> rejected
    }

Confirmation always wins over rejection when both would match, because a proven
weakness is a stronger fact than apparent safe handling.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from core.finding import VerificationStatus
from poc.poc import Poc

# Arabic one-liners stored as evidence, so every surface (report, web UI, JSON)
# explains the verdict the same way.
_REASON_AR = {
    "not_run": "لم يُشغَّل الإثبات (التنفيذ غير مفعّل).",
    "not_executed": "لم يُنفَّذ طلب (الإثبات يدوي أو خارج النطاق المحلي).",
    "refused": "رُفض التشغيل للحفاظ على السلامة؛ لا حكم آلي.",
    "error": "تعذّر الوصول للهدف المحلي أثناء التشغيل؛ لا حكم آلي.",
    "no_rules": "لا يوجد اختبار آلي لهذا النوع؛ يحتاج مراجعة بشرية.",
    "inconclusive": "شُغّل الإثبات لكن الرد غير حاسم؛ يحتاج مراجعة بشرية.",
    "confirmed": "شُغّل الإثبات على نسخة محلية وأثبت الرد وجود الثغرة.",
    "rejected": "شُغّل الإثبات على نسخة محلية وعالج التطبيق الحمولة بأمان.",
}


def _body(run: Dict[str, Any]) -> str:
    return str(run.get("response_snippet") or "")


def _header(run: Dict[str, Any], name: str) -> str:
    headers = run.get("response_headers") or {}
    name = name.lower()
    for key, value in headers.items():
        if str(key).lower() == name:
            return str(value)
    # The runner also lifts Location into a dedicated field.
    if name == "location" and run.get("location"):
        return str(run["location"])
    return ""


def _any_match(patterns, text: str) -> Optional[str]:
    for pat in patterns or ():
        if re.search(pat, text, re.IGNORECASE | re.DOTALL):
            return pat
    return None


def judge(poc: Poc) -> Tuple[VerificationStatus, Dict[str, Any]]:
    """
    Reach a verdict on ``poc`` from its recorded run. Returns the status and a
    JSON-serialisable evidence dict. Never sends a request.
    """
    run = poc.run
    if not run:
        return VerificationStatus.NOT_RUN, {"reason": _REASON_AR["not_run"]}

    status = run.get("status")
    if status == "skipped":
        return VerificationStatus.NOT_RUN, {"reason": _REASON_AR["not_run"]}
    if status == "refused":
        return VerificationStatus.UNVERIFIABLE, {
            "reason": _REASON_AR["refused"], "detail": run.get("detail")}
    if status == "error":
        return VerificationStatus.UNVERIFIABLE, {
            "reason": _REASON_AR["error"], "detail": run.get("detail")}
    if status != "ran":
        return VerificationStatus.UNVERIFIABLE, {"reason": _REASON_AR["not_executed"]}

    check = poc.check
    if not check:
        return VerificationStatus.UNVERIFIABLE, {"reason": _REASON_AR["no_rules"]}

    body = _body(run)
    code = run.get("status_code")

    # --- confirmation (strongest) ---------------------------------------
    hit = _any_match(check.get("confirm_body"), body)
    if hit:
        return VerificationStatus.CONFIRMED, {
            "reason": _REASON_AR["confirmed"], "matched": hit, "where": "body"}
    if code is not None and code in (check.get("confirm_status") or []):
        ch = check.get("confirm_header")
        if ch:
            value = _header(run, ch["name"])
            if _any_match([ch["regex"]], value):
                return VerificationStatus.CONFIRMED, {
                    "reason": _REASON_AR["confirmed"],
                    "matched": f"{code} {ch['name']}: {value}", "where": "header"}
        else:
            return VerificationStatus.CONFIRMED, {
                "reason": _REASON_AR["confirmed"], "matched": str(code), "where": "status"}

    # --- safe handling (rejection) --------------------------------------
    hit = _any_match(check.get("reject_body"), body)
    if hit:
        return VerificationStatus.REJECTED, {
            "reason": _REASON_AR["rejected"], "matched": hit, "where": "body"}
    rh = check.get("reject_header")
    if rh:
        value = _header(run, rh["name"])
        if _any_match([rh["regex"]], value):
            return VerificationStatus.REJECTED, {
                "reason": _REASON_AR["rejected"],
                "matched": f"{rh['name']}: {value}", "where": "header"}

    return VerificationStatus.UNVERIFIABLE, {"reason": _REASON_AR["inconclusive"]}


def apply_verdict(finding, poc: Poc) -> VerificationStatus:
    """
    Judge ``poc`` and record the verdict on ``finding``.

    Sets ``finding.verification`` and stores the evidence under
    ``finding.evidence["verification"]`` and on ``poc.run["verdict"]`` so the
    verdict travels with both the finding and its PoC. Returns the status.
    """
    status, evidence = judge(poc)
    finding.verification = status
    evidence = {"status": status.value, **evidence}
    finding.evidence["verification"] = evidence
    if poc.run is not None:
        poc.run["verdict"] = status.value
    return status
