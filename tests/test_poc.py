"""
PoC generation + the local-only, fail-closed execution guard.

No live target is ever contacted except a throwaway loopback HTTP server the
test itself starts. The safety gate (:mod:`poc.runner`) is exercised against
loopback, ``is_local`` and remote targets, including a hostname that *resolves*
to a public address (monkeypatched DNS) — which must be refused.
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer

import pytest

import poc
from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from core.scope import Scope, Target, TargetType
from poc.poc import HttpRequest, Poc, WARNING_AR
from poc.runner import PocSafetyError, assert_runnable_locally, is_local_target, run_poc


# --------------------------------------------------------------------------- #
# Fixtures / helpers
# --------------------------------------------------------------------------- #

def dast_finding(title, cwe, *, uri, method="GET", param="q",
                 owasp=OwaspCategory.A03_INJECTION, module="dast"):
    return Finding(
        title=title, severity=Severity.HIGH, owasp_category=owasp,
        target="local", source_module=module,
        evidence={"tool": "zap", "instances": [{"uri": uri, "method": method, "param": param}]},
        location=uri, tags=[cwe] if cwe else [],
    )


def sast_finding(title, cwe, owasp=OwaspCategory.A03_INJECTION):
    return Finding(
        title=title, severity=Severity.MEDIUM, owasp_category=owasp,
        target="local", source_module="sast", location="src/app.js:42",
        tags=[cwe] if cwe else [],
    )


def make_scope(target):
    return Scope(engagement="t", authorized=True, targets={target.name: target})


LOCAL = Target(name="local", type=TargetType.WEB, hosts=["127.0.0.1"],
               urls=["http://127.0.0.1:3000"])


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("cwe,expected", [
    ("CWE-89", "sql-injection"),
    ("CWE-79", "xss"),
    ("CWE-78", "command-injection"),
    ("CWE-22", "path-traversal"),
    ("CWE-918", "ssrf"),
    ("CWE-601", "open-redirect"),
    ("CWE-639", "idor"),
    ("CWE-798", "hardcoded-secret"),
])
def test_classify_by_cwe(cwe, expected):
    f = sast_finding("whatever", cwe)
    assert poc.classify(f) == expected


def test_classify_by_keyword_when_no_cwe():
    assert poc.classify(sast_finding("Reflected Cross-Site Scripting", None)) == "xss"
    assert poc.classify(sast_finding("Possible SQL injection in query", None)) == "sql-injection"


def test_classify_owasp_fallback():
    f = Finding(title="Broken access", severity=Severity.HIGH,
                owasp_category=OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                target="local", source_module="authz")
    assert poc.classify(f) == "idor"
    g = Finding(title="dep", severity=Severity.LOW,
                owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS,
                target="local", source_module="sca")
    assert poc.classify(g) == "vulnerable-dependency"


def test_classify_generic_default():
    f = Finding(title="Odd thing", severity=Severity.INFO,
                owasp_category=OwaspCategory.UNMAPPED, target="local", source_module="recon")
    assert poc.classify(f) == "generic"


# --------------------------------------------------------------------------- #
# Generation
# --------------------------------------------------------------------------- #

def test_sqli_dast_is_runnable_http_with_payload():
    p = poc.generate(dast_finding("SQLi", "CWE-89",
                                  uri="http://127.0.0.1:3000/search?q=apple"))
    assert p.runnable and p.language == "http" and p.request is not None
    assert p.request.method == "GET"
    assert "OR" in p.request.url and "1" in p.request.url  # payload injected into q
    assert p.warning == WARNING_AR
    assert p.expected  # has a vulnerable-vs-safe note


def test_post_finding_puts_payload_in_body():
    p = poc.generate(dast_finding("SQLi", "CWE-89", method="POST", param="name",
                                  uri="http://127.0.0.1:3000/login"))
    assert p.request.method == "POST"
    assert p.request.body and "name=" in p.request.body
    assert p.request.headers.get("Content-Type") == "application/x-www-form-urlencoded"


def test_sast_finding_without_endpoint_is_manual_text():
    p = poc.generate(sast_finding("XSS sink", "CWE-79"))
    assert p.runnable is False and p.language == "text" and p.request is None
    assert "<script>" in p.content  # payload shown for manual reproduction
    assert "src/app.js:42" in p.content


def test_idor_bumps_identifier():
    p = poc.generate(dast_finding("IDOR", "CWE-639", param=None,
                                  uri="http://127.0.0.1:3000/api/users/41",
                                  owasp=OwaspCategory.A01_BROKEN_ACCESS_CONTROL))
    assert p.runnable and "/api/users/42" in p.request.url


def test_vulnerable_dependency_is_manual_and_names_package():
    f = Finding(title="lodash vulnerable", severity=Severity.HIGH,
                owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS, target="local",
                source_module="sca", evidence={"package": "lodash", "version": "4.17.4"},
                tags=["CVE-2019-10744"])
    p = poc.generate(f)
    assert p.runnable is False and p.vuln_type == "vulnerable-dependency"
    assert "lodash@4.17.4" in p.content


def test_ssrf_uses_internal_url_payload():
    p = poc.generate(dast_finding("SSRF", "CWE-918", param="url",
                                  uri="http://127.0.0.1:3000/fetch?url=x",
                                  owasp=OwaspCategory.A10_SSRF))
    assert p.runnable and "127.0.0.1" in p.request.url


def test_diagnostic_finding_gets_no_poc():
    diag = Finding(title="semgrep not installed", severity=Severity.INFO,
                   owasp_category=OwaspCategory.UNMAPPED, target="local",
                   source_module="sast", tags=["diagnostic", "tool:semgrep"])
    assert poc.generate(diag) is None


def test_poc_dict_roundtrip():
    p = poc.generate(dast_finding("SQLi", "CWE-89", uri="http://127.0.0.1:3000/s?q=1"))
    again = Poc.from_dict(p.to_dict())
    assert again.request.url == p.request.url and again.vuln_type == p.vuln_type


# --------------------------------------------------------------------------- #
# annotate()
# --------------------------------------------------------------------------- #

def test_annotate_attaches_into_evidence_and_counts():
    findings = [dast_finding("SQLi", "CWE-89", uri="http://127.0.0.1:3000/s?q=1"),
                sast_finding("XSS", "CWE-79")]
    made = poc.annotate(findings)
    assert made == 2
    assert findings[0].evidence["poc"]["runnable"] is True
    assert findings[1].evidence["poc"]["runnable"] is False


def test_annotate_is_idempotent():
    f = dast_finding("SQLi", "CWE-89", uri="http://127.0.0.1:3000/s?q=1")
    assert poc.annotate([f]) == 1
    assert poc.annotate([f]) == 0  # already annotated, untouched


def test_annotate_results_maps_targets():
    results = {"local": [dast_finding("SQLi", "CWE-89", uri="http://127.0.0.1:3000/s?q=1")]}
    assert poc.annotate_results(results) == 1


# --------------------------------------------------------------------------- #
# Local-only guard
# --------------------------------------------------------------------------- #

def test_is_local_target_variants():
    assert is_local_target(LOCAL) is True
    assert is_local_target(Target(name="l", type=TargetType.WEB, urls=["http://localhost:8080"])) is True
    assert is_local_target(Target(name="vm", type=TargetType.WEB, hosts=["app.internal"],
                                  is_local=True)) is True
    # Remote, and the fail-closed empty case.
    assert is_local_target(Target(name="p", type=TargetType.WEB, hosts=["example.com"],
                                  urls=["https://example.com"])) is False
    assert is_local_target(Target(name="empty", type=TargetType.WEB)) is False


def runnable_poc(url):
    return Poc(finding_id="x", vuln_type="sql-injection", title="t", summary="s",
               language="http", content="c", runnable=True, request=HttpRequest("GET", url))


def test_assert_refuses_non_runnable():
    p = Poc(finding_id="x", vuln_type="xss", title="t", summary="s", language="text",
            content="manual", runnable=False)
    with pytest.raises(PocSafetyError):
        assert_runnable_locally(p, LOCAL, make_scope(LOCAL))


def test_assert_refuses_remote_target():
    remote = Target(name="prod", type=TargetType.WEB, hosts=["example.com"],
                    urls=["https://example.com"])
    p = runnable_poc("https://example.com/s?q=1")
    with pytest.raises(PocSafetyError):
        assert_runnable_locally(p, remote, make_scope(remote))


def test_assert_refuses_out_of_scope_url_on_local():
    # Target is local (loopback name), but the PoC URL is a different host that
    # is not within the target's authorized scope.
    local = Target(name="local", type=TargetType.WEB, urls=["http://localhost:3000"])
    p = runnable_poc("http://10.1.2.3:3000/other")
    with pytest.raises(PocSafetyError):
        assert_runnable_locally(p, local, make_scope(local))


def test_assert_refuses_hostname_resolving_to_public(monkeypatch):
    # is_local target with a real hostname that DNS maps to a PUBLIC ip -> refused.
    vm = Target(name="vm", type=TargetType.WEB, hosts=["sneaky.example"],
                urls=["http://sneaky.example"], is_local=True)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))])
    p = runnable_poc("http://sneaky.example/s?q=1")
    with pytest.raises(PocSafetyError):
        assert_runnable_locally(p, vm, make_scope(vm))


def test_assert_allows_is_local_hostname_resolving_to_private(monkeypatch):
    vm = Target(name="vm", type=TargetType.WEB, hosts=["box.internal"],
                urls=["http://box.internal"], is_local=True)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 0))])
    url = assert_runnable_locally(runnable_poc("http://box.internal/s?q=1"), vm, make_scope(vm))
    assert url == "http://box.internal/s?q=1"


def test_run_poc_skipped_without_allow_run():
    r = run_poc(runnable_poc("http://127.0.0.1:3000/s?q=1"), LOCAL, make_scope(LOCAL),
                allow_run=False)
    assert r["status"] == "skipped"


def test_run_poc_refused_on_remote_does_not_raise():
    remote = Target(name="prod", type=TargetType.WEB, hosts=["example.com"],
                    urls=["https://example.com"])
    r = run_poc(runnable_poc("https://example.com/s?q=1"), remote, make_scope(remote),
                allow_run=True)
    assert r["status"] == "refused"


# --------------------------------------------------------------------------- #
# Real execution — against a throwaway loopback server only.
# --------------------------------------------------------------------------- #

class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"echo:" + self.path.encode())

    def log_message(self, *a):
        pass


@pytest.fixture
def loopback_server():
    srv = TCPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()


def test_run_poc_executes_against_loopback(loopback_server):
    port = loopback_server
    target = Target(name="local", type=TargetType.WEB, hosts=["127.0.0.1"],
                    urls=[f"http://127.0.0.1:{port}"])
    p = runnable_poc(f"http://127.0.0.1:{port}/search?q=INJECT")
    r = run_poc(p, target, make_scope(target), allow_run=True)
    assert r["status"] == "ran"
    assert r["status_code"] == 200
    assert "INJECT" in r["response_snippet"]
    assert p.run is r  # stored back on the poc


def test_run_results_runs_and_stores(loopback_server):
    port = loopback_server
    target = Target(name="local", type=TargetType.WEB, hosts=["127.0.0.1"],
                    urls=[f"http://127.0.0.1:{port}"])
    f = dast_finding("SQLi", "CWE-89", uri=f"http://127.0.0.1:{port}/search?q=apple")
    results = {"local": [f]}
    poc.annotate_results(results)
    ran = poc.run_results(results, make_scope(target), allow_run=True)
    assert ran == 1
    assert f.evidence["poc"]["run"]["status"] == "ran"


# --------------------------------------------------------------------------- #
# Scope parsing
# --------------------------------------------------------------------------- #

def test_scope_parses_is_local_flag():
    scope = Scope.from_dict({
        "engagement": "t", "authorized": True,
        "targets": [
            {"name": "a", "type": "web", "urls": ["http://127.0.0.1:3000"], "is_local": True},
            {"name": "b", "type": "web", "urls": ["http://127.0.0.1:4000"]},
            {"name": "c", "type": "web", "urls": ["http://127.0.0.1:5000"], "is_local": "yes"},
        ],
    })
    assert scope.targets["a"].is_local is True
    assert scope.targets["b"].is_local is False
    assert scope.targets["c"].is_local is False  # only literal True opts in
