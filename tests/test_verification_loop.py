"""
End-to-end verification loop against a *local* mock app.

This is the cloud-container stand-in for "run the PoC on a local Juice Shop":
it starts a throwaway vulnerable HTTP server on 127.0.0.1 and drives the whole
loop for each vulnerability class —

    finding → generate PoC → run_poc (local-only gate) → judge → verdict

— then asserts the automated verdict, that a confirmed finding is marked
``CONFIRMED`` and a safely-handled one ``REJECTED`` and auto-suppressed.

Nothing but loopback is ever contacted.
"""

import threading
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import poc
from core.finding import Finding, FindingStatus, OwaspCategory, Severity, VerificationStatus
from core.scope import Scope, Target, TargetType


# --------------------------------------------------------------------------- #
# A deliberately vulnerable (and, on some paths, safe) local app.
# --------------------------------------------------------------------------- #

class _VulnApp(BaseHTTPRequestHandler):
    def _send(self, code, body=b"", ctype="text/html", location=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        q = parse_qs(parts.query, keep_blank_values=True)

        def first(name):
            return (q.get(name) or [""])[0]

        if path == "/xss":                       # reflects raw -> XSS confirmed
            self._send(200, f"<div>results for {first('q')}</div>".encode())
        elif path == "/xss-safe":                # reflects escaped -> XSS rejected
            import html
            self._send(200, f"<div>results for {html.escape(first('q'))}</div>".encode())
        elif path == "/search":                  # SQL error on a quote -> SQLi confirmed
            if "'" in first("id"):
                self._send(500, b"SQLITE_ERROR: near \"'\": syntax error")
            else:
                self._send(200, b"[]")
        elif path == "/file":                    # serves outside the dir -> traversal confirmed
            if "etc/passwd" in first("file"):
                self._send(200, b"root:x:0:0:root:/root:/bin/bash\n", ctype="text/plain")
            else:
                self._send(200, b"(file)")
        elif path == "/ping":                    # runs the shell -> cmdi confirmed
            if ";" in first("host"):
                self._send(200, b"PING 127.0.0.1\nuid=0(root) gid=0(root) groups=0(root)\n",
                           ctype="text/plain")
            else:
                self._send(200, b"PING 127.0.0.1 ok")
        elif path == "/go":                      # bounces anywhere -> open redirect confirmed
            self._send(302, b"", location=first("next"))
        else:
            self._send(404, b"not found")

    def log_message(self, *a):
        pass


@pytest.fixture
def app():
    srv = TCPServer(("127.0.0.1", 0), _VulnApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()


def _finding(title, cwe, owasp, uri, param):
    return Finding(
        title=title, severity=Severity.HIGH, owasp_category=owasp,
        target="local", source_module="dast", location=uri,
        evidence={"tool": "zap", "instances": [{"uri": uri, "method": "GET", "param": param}]},
        tags=[cwe],
    )


def _scope(port):
    target = Target(name="local", type=TargetType.WEB, hosts=["127.0.0.1"],
                    urls=[f"http://127.0.0.1:{port}"])
    return Scope(engagement="t", authorized=True, targets={"local": target}), target


# --------------------------------------------------------------------------- #
# Each class confirms when the app is vulnerable.
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("title,cwe,owasp,path,param", [
    ("XSS", "CWE-79", OwaspCategory.A03_INJECTION, "/xss?q=apple", "q"),
    ("SQLi", "CWE-89", OwaspCategory.A03_INJECTION, "/search?id=1", "id"),
    ("Traversal", "CWE-22", OwaspCategory.A01_BROKEN_ACCESS_CONTROL, "/file?file=readme", "file"),
    ("Cmd", "CWE-78", OwaspCategory.A03_INJECTION, "/ping?host=1.1.1.1", "host"),
    ("Redirect", "CWE-601", OwaspCategory.A01_BROKEN_ACCESS_CONTROL, "/go?next=/home", "next"),
])
def test_vulnerable_endpoint_is_confirmed(app, title, cwe, owasp, path, param):
    port = app
    scope, _ = _scope(port)
    f = _finding(title, cwe, owasp, f"http://127.0.0.1:{port}{path}", param)
    results = {"local": [f]}
    summary = poc.verify_results(results, scope, allow_run=True, auto_suppress=True)
    assert f.verification == VerificationStatus.CONFIRMED, f.evidence.get("verification")
    assert f.status == FindingStatus.OPEN          # confirmed is never suppressed
    assert summary["confirmed"] == 1
    assert summary["ran"] == 1
    # The verdict and its proof travel with the PoC and the finding.
    assert f.evidence["poc"]["run"]["verdict"] == "confirmed"
    assert f.evidence["verification"]["status"] == "confirmed"


def test_safe_endpoint_is_rejected_and_suppressed(app):
    port = app
    scope, _ = _scope(port)
    f = _finding("XSS", "CWE-79", OwaspCategory.A03_INJECTION,
                 f"http://127.0.0.1:{port}/xss-safe?q=apple", "q")
    results = {"local": [f]}
    summary = poc.verify_results(results, scope, allow_run=True, auto_suppress=True)
    assert f.verification == VerificationStatus.REJECTED
    assert f.status == FindingStatus.FALSE_POSITIVE           # auto-suppressed
    assert f.evidence["suppressed_by"] == "verification"
    assert summary["rejected"] == 1
    assert summary["auto_suppressed"] == 1


def test_no_auto_suppress_keeps_rejected_open(app):
    port = app
    scope, _ = _scope(port)
    f = _finding("XSS", "CWE-79", OwaspCategory.A03_INJECTION,
                 f"http://127.0.0.1:{port}/xss-safe?q=apple", "q")
    results = {"local": [f]}
    poc.verify_results(results, scope, allow_run=True, auto_suppress=False)
    assert f.verification == VerificationStatus.REJECTED
    assert f.status == FindingStatus.OPEN


def test_non_local_target_is_refused_and_unverifiable():
    # Fail-closed: a remote target is never contacted; the verdict is honest.
    target = Target(name="prod", type=TargetType.WEB, hosts=["example.com"],
                    urls=["https://example.com"])
    scope = Scope(engagement="t", authorized=True, targets={"prod": target})
    f = _finding("XSS", "CWE-79", OwaspCategory.A03_INJECTION,
                 "https://example.com/xss?q=1", "q")
    results = {"prod": [f]}
    summary = poc.verify_results(results, scope, allow_run=True, auto_suppress=True)
    assert f.verification == VerificationStatus.UNVERIFIABLE
    assert f.status == FindingStatus.OPEN
    assert summary["ran"] == 0


def test_dependency_finding_is_unverifiable(app):
    # SCA findings have no runnable PoC → never falsely confirmed or rejected.
    port = app
    scope, _ = _scope(port)
    f = Finding(title="lodash < 4.17.21", severity=Severity.HIGH,
                owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS,
                target="local", source_module="sca",
                evidence={"package": "lodash", "version": "4.17.0"}, tags=["CVE-2021-23337"])
    results = {"local": [f]}
    poc.verify_results(results, scope, allow_run=True, auto_suppress=True)
    assert f.verification == VerificationStatus.UNVERIFIABLE
    assert f.status == FindingStatus.OPEN
