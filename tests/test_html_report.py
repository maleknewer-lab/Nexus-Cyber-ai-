"""HTML report rendering and the history command line."""

import re

import pytest

import nexus_history
from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from core.fingerprint import fingerprint
from core.history import ScanHistory, ScanRecord
from core.suppressions import SuppressionStore
from nexus_cli import main as cli_main
from reporting import html_report
from reporting.scan_view import build_view

COVERAGE = {"app": {"semgrep": ["p"]}}


def mk(title, sev=Severity.HIGH, owasp=OwaspCategory.A03_INJECTION, tags=("CWE-89",), **kw):
    kw.setdefault("evidence", {"check_id": title, "code_hash": title, "code": f"code of {title}"})
    return Finding(title=title, severity=sev, owasp_category=owasp, target="app",
                   source_module="sast", tags=list(tags), location="src/a.js:3", **kw)


def scan(*findings, day=1, **kw):
    return ScanRecord(engagement="shop", targets=["app"], modules=["sast"], coverage=COVERAGE,
                      id=f"2026010{day}-000000-aaaaaaaa", started_at=f"2026-01-0{day}T10:00:00+00:00",
                      results={"app": list(findings)}, **kw)


def render(record, base=None):
    return html_report.render(build_view(record, base, SuppressionStore()))


def test_ordered_by_owasp_then_severity_with_details_and_kb():
    page = render(scan(
        mk("ssrf-one", owasp=OwaspCategory.A10_SSRF, tags=["CWE-918"], sev=Severity.CRITICAL),
        mk("sql-low", sev=Severity.LOW), mk("sql-high"),
        mk("xss-critical", sev=Severity.CRITICAL, tags=["CWE-79"]),
        mk("access", owasp=OwaspCategory.A01_BROKEN_ACCESS_CONTROL, tags=["CWE-639"]),
    ))
    titles = re.findall(r'class="title">([^<]+)', page)
    assert titles == ["access", "xss-critical", "sql-high", "sql-low", "ssrf-one"]
    assert "code of sql-high" in page and "src/a.js:3" in page
    assert page.count("<h3>حقن SQL</h3>") == 1  # explained once for both findings
    assert "parameterized queries" in page


def test_untrusted_text_is_escaped_and_links_are_http_only():
    evil = "</style></script><script>alert(1)</script><img src=x onerror=alert(2)>"
    page = render(scan(mk(evil, description=evil, remediation=evil, evidence={"code": evil, evil: evil},
                          references=["javascript:alert(3)", "https://ok.example/?a=1&b=\"><script>"]),
                       error=evil, state="failed"))
    assert "<img" not in page and page.count("<script>") == 1
    assert 'href="javascript' not in page
    assert 'href="https://ok.example/' in page
    assert "default-src 'none'" in page.replace("&#39;", "'")


def test_changes_false_positives_and_gaps():
    fp = mk("noise", evidence={"check_id": "noise", "suppressed_reason": "constant"})
    fp.status = FindingStatus.FALSE_POSITIVE
    note = mk("semgrep run failed", owasp=OwaspCategory.UNMAPPED, tags=["diagnostic"])
    page = render(scan(mk("old"), mk("fresh"), fp, note, day=2, failed_steps=["app: SCA"]),
                  base=scan(mk("old"), mk("repaired")))
    assert page.count("badge-new\">") == 1 and page.count("badge-persisting\">") == 1
    assert "repaired" in page and "constant" in page
    assert "app: semgrep run failed" in page and "app: SCA" in page
    assert '<strong class="sev-high">2</strong>' in page  # the false positive is not counted


def test_development_packages_come_last_and_are_counted():
    a06 = OwaspCategory.A06_VULNERABLE_COMPONENTS
    page = render(scan(mk("test-tool", sev=Severity.CRITICAL, owasp=a06, tags=["sca", "dev-dependency"]),
                       mk("web-library", owasp=a06, tags=["sca"])))
    assert re.findall(r'class="title">([^<]+)', page) == ["web-library", "test-tool"]
    assert page.count("للتطوير فقط</span>") == 1
    assert "منها 1 في مكتبات للتطوير فقط" in page
    assert "للتطوير فقط" not in render(scan(mk("web-library", owasp=a06, tags=["sca"])))


def test_empty_scan_renders():
    assert "لم تُسجَّل نتائج مفتوحة" in render(scan())


# ---- command lines -------------------------------------------------------

def test_history_cli(tmp_path, capsys, monkeypatch):
    history = ScanHistory()
    history.save(scan(mk("a"), mk("b")))
    latest = scan(mk("a"), mk("c"), day=2)
    history.save(latest)
    fp = fingerprint(latest.findings[1])

    def run(*argv):
        code = nexus_history.main(list(argv))
        return code, capsys.readouterr().out

    assert run("list")[1].splitlines()[0].startswith(latest.id)
    assert fp in run("findings", "latest")[1]
    assert "new: 1" in run("diff", "20260101-000000-aaaaaaaa", "latest")[1]
    assert run("mark", "latest", fp, "--reason", "why")[0] == 0
    assert "why" in run("marks")[1]
    assert "new: 0" in run("diff", "20260101-000000-aaaaaaaa", "latest")[1]
    out = tmp_path / "r" / "report.html"
    assert run("report", "latest", "-o", str(out))[0] == 0
    assert "why" in out.read_text(encoding="utf-8")
    assert run("unmark", fp)[0] == 0
    assert run("unmark", fp)[0] == 1
    assert run("report", "20990101-000000-aaaaaaaa", "-o", str(out))[0] == 1


@pytest.mark.parametrize("extra, recorded", [([], 1), (["--no-history"], 0)])
def test_scan_cli_records_and_writes_html(tmp_path, monkeypatch, extra, recorded):
    monkeypatch.setattr("core.orchestrator.Orchestrator.run", lambda self, t: {"juice-shop": [mk("a")]})
    out = tmp_path / "report.html"
    assert cli_main(["--scope", "benchmark/scope.benchmark.yaml", "--target", "juice-shop",
                     "--html", str(out), *extra]) == 0
    assert "code of a" in out.read_text(encoding="utf-8")
    assert len(ScanHistory().list()) == recorded


def test_verification_badge_rendered():
    from core.finding import VerificationStatus
    f = mk("xss", tags=["CWE-79"], owasp=OwaspCategory.A03_INJECTION)
    f.verification = VerificationStatus.CONFIRMED
    f.evidence["verification"] = {"status": "confirmed", "reason": "أثبت الرد الثغرة",
                                  "matched": "<script>alert"}
    f.evidence["poc"] = {"vuln_type": "xss", "runnable": True, "content": "GET /x",
                         "warning": "w", "summary": "s", "expected": "e", "run": None}
    page = render(scan(f))
    assert '<span class="badge badge-confirmed">مؤكَّد</span>' in page
    assert "<strong>التحقق:</strong>" in page
    # a not_run verification shows no verdict line
    g = mk("sqli")
    g.evidence["poc"] = {"vuln_type": "sql-injection", "runnable": True, "content": "GET /s",
                        "warning": "w", "summary": "s", "expected": "e", "run": None}
    page2 = render(scan(g))
    assert "<strong>التحقق:</strong>" not in page2


def test_report_says_what_the_dast_tools_did(tmp_path):
    record = scan(mk("a"), tool_runs={"app": [
        {"tool": "zap", "url": "http://127.0.0.1:3000", "findings": 12},
        {"tool": "nuclei", "url": "http://127.0.0.1:3000", "findings": 0,
         "templates": 13131, "requests": 8900, "errors": 40}]})
    history = ScanHistory(tmp_path)
    history.save(record)
    page = " ".join(render(history.load(record.id)).split())
    assert "13131 قالباً مُحمَّلاً، 8900 طلباً (40 منها فشل)، 0 نتيجة" in page
    assert "12 نتيجة" in page
    assert "ما نفّذته أدوات" not in render(scan(mk("a")))  # a scan from before this was recorded
