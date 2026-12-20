"""Benchmark scoring tests — pure, no live target."""

from benchmark import scoring
from core.finding import Finding, FindingStatus, OwaspCategory, Severity

GROUND_TRUTH = {
    "target": "t",
    "owasp_expected": [
        {"id": "A03:2021-Injection", "detectable_by": ["sast", "dast"]},
        {"id": "A06:2021-Vulnerable and Outdated Components", "detectable_by": ["sast"]},
        {"id": "A01:2021-Broken Access Control", "detectable_by": ["dast"]},
        {"id": "A05:2021-Security Misconfiguration", "detectable_by": ["recon", "dast"]},
    ],
}


def mk(owasp, status=FindingStatus.OPEN):
    return Finding(
        title="x", severity=Severity.HIGH, owasp_category=owasp,
        target="t", source_module="sast", status=status,
    )


def test_detectable_subset_for_sast_only():
    # Only A03 and A06 are sast-detectable.
    result = scoring.score([], GROUND_TRUTH, ["sast"])
    assert result.expected_total == 4
    assert result.expected_detectable == 2


def test_detection_rate_counts_only_detectable():
    findings = [mk(OwaspCategory.A03_INJECTION)]  # 1 of 2 sast-detectable
    result = scoring.score(findings, GROUND_TRUTH, ["sast"])
    assert "A03:2021-Injection" in result.detected
    assert result.detection_rate == 0.5


def test_suppressed_findings_do_not_count_as_detected():
    findings = [mk(OwaspCategory.A03_INJECTION, status=FindingStatus.FALSE_POSITIVE)]
    result = scoring.score(findings, GROUND_TRUTH, ["sast"])
    assert "A03:2021-Injection" not in result.detected
    assert result.suppressed_false_positives == 1


def test_missed_lists_detectable_but_unseen():
    result = scoring.score([mk(OwaspCategory.A03_INJECTION)], GROUND_TRUTH, ["sast"])
    assert "A06:2021-Vulnerable and Outdated Components" in result.missed


def test_unexpected_open_flagged():
    findings = [mk(OwaspCategory.A10_SSRF)]  # not in ground truth
    result = scoring.score(findings, GROUND_TRUTH, ["sast"])
    assert "A10:2021-Server-Side Request Forgery" in result.unexpected_open


def test_full_run_includes_recon_category():
    # recon active -> A05 becomes detectable.
    result = scoring.score([mk(OwaspCategory.A05_SECURITY_MISCONFIGURATION)],
                           GROUND_TRUTH, ["recon", "sast"])
    assert "A05:2021-Security Misconfiguration" in result.detected


def test_report_formats_without_error():
    result = scoring.score([mk(OwaspCategory.A03_INJECTION)], GROUND_TRUTH, ["sast"])
    text = scoring.format_report(result)
    assert "Detection rate" in text
