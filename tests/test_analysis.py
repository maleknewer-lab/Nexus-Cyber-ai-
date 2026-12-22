"""Analysis layer tests."""

from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from modules.analysis import AnalysisLayer, analyze_results


def mk(title, sev=Severity.MEDIUM, owasp=OwaspCategory.A03_INJECTION,
       location="src/db.js:42", target="app", tags=None, check_id=None):
    return Finding(
        title=title, severity=sev, owasp_category=owasp,
        target=target, source_module="sast", location=location,
        tags=tags or [], evidence={"check_id": check_id} if check_id else {},
    )


def test_dedupe_merges_identical_findings():
    a = mk("SQLi", tags=["rule-a"])
    b = mk("SQLi", tags=["rule-b"])
    out = AnalysisLayer().analyze([a, b])
    assert len(out) == 1
    assert set(out[0].tags) >= {"rule-a", "rule-b"}
    assert out[0].evidence.get("duplicates_merged") == 1


def test_dedupe_keeps_higher_severity():
    low = mk("SQLi", sev=Severity.LOW)
    high = mk("SQLi", sev=Severity.CRITICAL)
    out = AnalysisLayer().analyze([low, high])
    assert len(out) == 1
    assert out[0].severity == Severity.CRITICAL


def test_suppress_node_modules_path():
    f = mk("Hardcoded secret", location="node_modules/leftpad/index.js:3")
    out = AnalysisLayer().analyze([f])
    assert out[0].status == FindingStatus.FALSE_POSITIVE
    assert "non-first-party" in out[0].evidence["suppressed_reason"]


def test_suppress_rule_by_id():
    f = mk("Noisy", check_id="noisy.rule")
    out = AnalysisLayer(suppress_rules=["noisy.rule"]).analyze([f])
    assert out[0].status == FindingStatus.FALSE_POSITIVE


def test_real_finding_not_suppressed():
    f = mk("SQLi", location="src/db.js:42")
    out = AnalysisLayer().analyze([f])
    assert out[0].status == FindingStatus.OPEN


def test_cvss_assigned_from_severity():
    f = mk("SQLi", sev=Severity.HIGH)
    out = AnalysisLayer().analyze([f])
    assert out[0].cvss_score is not None and out[0].cvss_score > 0


def test_sorted_open_before_suppressed():
    real = mk("SQLi", location="src/a.js:1")
    fp = mk("X", location="node_modules/x.js:1", owasp=OwaspCategory.A05_SECURITY_MISCONFIGURATION)
    out = AnalysisLayer().analyze([fp, real])
    assert out[0].status == FindingStatus.OPEN
    assert out[-1].status == FindingStatus.FALSE_POSITIVE


def test_analyze_results_mapping():
    res = analyze_results({"app": [mk("SQLi"), mk("SQLi")]})
    assert len(res["app"]) == 1


def test_url_locations_are_not_path_suppressed():
    from core.finding import Finding, FindingStatus, OwaspCategory, Severity
    from modules.analysis import AnalysisLayer

    f = Finding(title="XSS", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
                target="t", source_module="dast", location="http://127.0.0.1:3000/test/build/x")
    out = AnalysisLayer().analyze([f])
    assert out[0].status == FindingStatus.OPEN


def test_folders_above_the_project_do_not_suppress():
    f = mk("SQLi", location="C:\\build\\shop\\src\\db.js:1")
    f.evidence["path"] = "src/db.js"
    assert AnalysisLayer().analyze([f])[0].status == FindingStatus.OPEN
