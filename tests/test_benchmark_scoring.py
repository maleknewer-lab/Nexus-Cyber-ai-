"""Benchmark scoring tests — pure, no live target."""

from pathlib import Path

import yaml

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


def mk_mod(owasp, module):
    return Finding(title="x", severity=Severity.HIGH, owasp_category=owasp,
                   target="t", source_module=module)


def test_detected_by_attributes_modules():
    findings = [
        mk_mod(OwaspCategory.A03_INJECTION, "sast"),
        mk_mod(OwaspCategory.A03_INJECTION, "dast"),
        mk_mod(OwaspCategory.A01_BROKEN_ACCESS_CONTROL, "dast"),
    ]
    result = scoring.score(findings, GROUND_TRUTH, ["sast", "dast"])
    assert result.detected_by["A03:2021-Injection"] == ["dast", "sast"]
    assert result.detected_by["A01:2021-Broken Access Control"] == ["dast"]
    assert result.open_by_module == {"sast": 1, "dast": 2}
    d = result.as_dict()
    assert d["detected_by"]["A03:2021-Injection"] == ["dast", "sast"]
    assert "[dast, sast]" in scoring.format_report(result)


def test_real_ground_truth_module_coverage():
    """The shipped ground truth: every category is detectable by some module,
    A06 needs SCA/DAST (not SAST), and the full pipeline covers all of them."""
    from pathlib import Path

    import yaml

    gt = yaml.safe_load((Path(__file__).resolve().parent.parent
                         / "benchmark" / "ground_truth.yaml").read_text(encoding="utf-8"))
    a06 = next(e for e in gt["owasp_expected"] if e["id"].startswith("A06"))
    assert "sca" in a06["detectable_by"] and "sast" not in a06["detectable_by"]
    full = scoring.score([], gt, ["recon", "sast", "sca", "dast"])
    assert full.expected_detectable == full.expected_total == len(gt["owasp_expected"])
    assert scoring.score([], gt, ["sast"]).expected_detectable == 7


def test_manual_tests_do_not_count_as_detected():
    todo = mk_mod(OwaspCategory.A03_INJECTION, "authz")
    todo.tags = ["manual-test"]
    result = scoring.score([todo], GROUND_TRUTH, ["sast"])
    assert result.detected == [] and result.total_open == 0


def test_precision_counts_reviewed_findings_only():
    def at(check, severity=Severity.HIGH, status=FindingStatus.OPEN, **evidence):
        location = f"C:\\x\\target-src\\routes\\{check}.ts:3"
        return Finding(title="x", severity=severity, owasp_category=OwaspCategory.A03_INJECTION, target="t",
                       source_module="sast", status=status, location=location, evidence={"check_id": check, **evidence})

    reviewed = {"findings": [
        {"check": "a", "place": "routes/a.ts:3", "verdict": "vulnerability"},
        {"check": "b", "place": "GET /b", "verdict": "hardening"},
        {"check": "c", "place": "routes/c.ts:3", "verdict": "false_alarm"},
        {"check": "d", "place": "routes/d.ts:3", "verdict": "false_alarm"}]}
    result = scoring.precision(
        [at("a"), at("b", route="GET /b"), at("c"), at("d", status=FindingStatus.FALSE_POSITIVE),
         at("e"), at("f", severity=Severity.INFO)], reviewed, r"C:\x\target-src")
    assert (result.vulnerability, result.hardening, result.false_alarm) == (1, 1, 1)
    assert result.not_reviewed == ["e routes/e.ts:3"]
    assert result.rate == 2 / 3
    assert scoring.precision([], reviewed, "x").rate is None


def _at(check, place, cwe=(), **evidence):
    return Finding(title="x", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION, target="t",
                   source_module="sast", location=f"/x/src/{place}", tags=[f"CWE-{n}" for n in cwe],
                   evidence={"check_id": check, **evidence})


def test_recall_needs_the_right_place_and_the_right_reason():
    known = [{"id": "sqli", "cwe": [89], "places": ["a.js:3-5"]},
             {"id": "idor", "cwe": [639], "places": ["b.js:9", "GET /b/:id"]},
             {"id": "xss", "cwe": [79], "places": ["c.js:1"]},
             {"id": "contract", "cwe": [841], "places": ["d.sol:1"], "out_of_reach": "not Node.js"}]
    found = [_at("sql", "a.js:5", [89]), _at("owner", "b.js:1", [639], route="GET /b/:id"),
             _at("hash", "c.js:1", [328]), _at("html", "c.js:2", [79])]
    result = scoring.recall(found, known, "/x/src")
    assert set(result.found) == {"sqli", "idor"}
    assert result.missed == ["xss", "contract"] and result.out_of_reach == ["contract"]
    assert result.rate == 2 / 4
    assert "2/3 of those the source can show" in scoring.format_recall("tagged", result)
    suppressed = _at("sql", "a.js:5", [89])
    suppressed.status = FindingStatus.FALSE_POSITIVE
    assert scoring.recall([suppressed], known, "/x/src").rate == 0


def test_right_findings_that_disappear_are_named():
    reviewed = {"findings": [
        {"check": "nexus-a", "place": "a.js:1", "verdict": "vulnerability"},
        {"check": "nexus-b", "place": "b.js:1", "verdict": "vulnerability"},
        {"check": "nexus-c", "place": "c.js:1", "verdict": "false_alarm"},
        {"check": "registry.rule", "place": "d.js:1", "verdict": "vulnerability"}]}
    merged = _at("nexus-new", "a.js:1", also_reported_by=["nexus-a"])
    assert scoring.lost([merged], reviewed, "/x/src") == ["nexus-b b.js:1"]
    assert scoring.precision([merged], reviewed, "/x/src").vulnerability == 1


def test_shipped_lists_are_consistent():
    folder = Path(__file__).resolve().parent.parent / "benchmark"
    known = yaml.safe_load((folder / "known_weaknesses.yaml").read_text(encoding="utf-8"))
    ids = [w["id"] for group in known.values() for w in group]
    assert len(known["tagged"]) == 31 and len(ids) == len(set(ids))
    reviewed = yaml.safe_load((folder / "reviewed_findings.yaml").read_text(encoding="utf-8"))["findings"]
    assert len(reviewed) == len({(r["check"], r["place"]) for r in reviewed})
    assert {r["verdict"] for r in reviewed} == {"vulnerability", "hardening", "false_alarm"}


def test_verification_counts_and_format():
    from core.finding import VerificationStatus
    fs = [
        Finding(title="a", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="t", source_module="dast", verification=VerificationStatus.CONFIRMED),
        Finding(title="b", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="t", source_module="dast", verification=VerificationStatus.REJECTED),
        Finding(title="c", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="t", source_module="dast", verification=VerificationStatus.UNVERIFIABLE),
        Finding(title="d", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="t", source_module="sast"),  # not_run default
    ]
    counts = scoring.verification_counts(fs)
    assert counts == {"confirmed": 1, "rejected": 1, "unverifiable": 1, "not_run": 1}
    assert "1 confirmed" in scoring.format_verification(counts)
    assert "no PoC was run" in scoring.format_verification(
        {"confirmed": 0, "rejected": 0, "unverifiable": 0, "not_run": 3})
