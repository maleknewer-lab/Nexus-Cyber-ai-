"""
The automated judge (:mod:`poc.verifier`) — pure, evidence-based verdicts.

These tests feed fabricated run-responses to :func:`poc.verifier.judge` and
check the verdict, with no network at all. The end-to-end loop (generate → run
on a local server → judge) lives in ``test_verification_loop.py``.
"""

import pytest

from core.finding import Finding, FindingStatus, OwaspCategory, Severity, VerificationStatus
from poc.poc import HttpRequest, Poc
from poc.verifier import apply_verdict, judge


def _poc(check=None, run=None, runnable=True):
    return Poc(finding_id="f1", vuln_type="xss", title="t", summary="s",
               language="http", content="GET / HTTP/1.1", runnable=runnable,
               request=HttpRequest("GET", "http://127.0.0.1/"), check=check, run=run)


def _ran(body="", status_code=200, headers=None, location=None):
    return {"status": "ran", "ran_against": "http://127.0.0.1/", "status_code": status_code,
            "response_headers": headers or {}, "response_snippet": body, "location": location}


# --------------------------------------------------------------------------- #
# Run status → verdict
# --------------------------------------------------------------------------- #

def test_no_run_is_not_run():
    status, ev = judge(_poc(run=None))
    assert status == VerificationStatus.NOT_RUN


def test_skipped_is_not_run():
    status, _ = judge(_poc(run={"status": "skipped", "detail": "x"}))
    assert status == VerificationStatus.NOT_RUN


def test_refused_is_unverifiable():
    status, ev = judge(_poc(run={"status": "refused", "detail": "not local"}))
    assert status == VerificationStatus.UNVERIFIABLE
    assert "detail" in ev


def test_error_is_unverifiable():
    status, _ = judge(_poc(run={"status": "error", "detail": "conn refused"}))
    assert status == VerificationStatus.UNVERIFIABLE


def test_ran_but_no_check_rules_is_unverifiable():
    # Classes like SSRF/IDOR carry no automatic check → a human decides.
    status, _ = judge(_poc(check=None, run=_ran(body="whatever")))
    assert status == VerificationStatus.UNVERIFIABLE


# --------------------------------------------------------------------------- #
# Body / header rules
# --------------------------------------------------------------------------- #

def test_confirm_body_match():
    check = {"confirm_body": [r"root:.*:0:0:"]}
    status, ev = judge(_poc(check=check, run=_ran(body="root:x:0:0:root:/root:/bin/sh")))
    assert status == VerificationStatus.CONFIRMED
    assert ev["where"] == "body"


def test_reject_body_match():
    check = {"confirm_body": [r"<script>"], "reject_body": [r"&lt;script&gt;"]}
    status, _ = judge(_poc(check=check, run=_ran(body="echo: &lt;script&gt;alert(1)")))
    assert status == VerificationStatus.REJECTED


def test_confirm_wins_over_reject():
    # Both would match; a proven weakness is the stronger fact.
    check = {"confirm_body": [r"<script>alert"], "reject_body": [r"safe"]}
    status, _ = judge(_poc(check=check, run=_ran(body="<script>alert(1)</script> safe")))
    assert status == VerificationStatus.CONFIRMED


def test_inconclusive_when_nothing_matches():
    check = {"confirm_body": [r"root:"], "reject_body": [r"escaped"]}
    status, _ = judge(_poc(check=check, run=_ran(body="200 OK nothing here")))
    assert status == VerificationStatus.UNVERIFIABLE


def test_confirm_status_and_header():
    check = {"confirm_status": [301, 302], "confirm_header": {"name": "location", "regex": r"example\.org"}}
    run = _ran(status_code=302, location="https://example.org/x")
    status, ev = judge(_poc(check=check, run=run))
    assert status == VerificationStatus.CONFIRMED
    assert ev["where"] == "header"


def test_confirm_status_header_mismatch_is_inconclusive():
    check = {"confirm_status": [302], "confirm_header": {"name": "location", "regex": r"example\.org"}}
    run = _ran(status_code=302, location="https://same-host.local/x")
    status, _ = judge(_poc(check=check, run=run))
    assert status == VerificationStatus.UNVERIFIABLE


def test_confirm_status_without_header_rule():
    check = {"confirm_status": [500]}
    status, _ = judge(_poc(check=check, run=_ran(status_code=500)))
    assert status == VerificationStatus.CONFIRMED


def test_header_read_from_response_headers_dict():
    check = {"confirm_status": [302], "confirm_header": {"name": "location", "regex": r"evil"}}
    run = _ran(status_code=302, headers={"Location": "http://evil.test/"}, location=None)
    status, _ = judge(_poc(check=check, run=run))
    assert status == VerificationStatus.CONFIRMED


# --------------------------------------------------------------------------- #
# apply_verdict records the result on the finding
# --------------------------------------------------------------------------- #

def test_apply_verdict_writes_finding_and_poc():
    f = Finding(title="XSS", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="local", source_module="dast")
    p = _poc(check={"confirm_body": [r"<script>alert"]},
             run=_ran(body="<script>alert(document.domain)</script>"))
    status = apply_verdict(f, p)
    assert status == VerificationStatus.CONFIRMED
    assert f.verification == VerificationStatus.CONFIRMED
    assert f.evidence["verification"]["status"] == "confirmed"
    assert p.run["verdict"] == "confirmed"
