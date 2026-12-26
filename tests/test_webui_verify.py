"""
Web UI: the per-finding "run the proof on a local copy" button.

Covers the ``POST /api/scans/{id}/verify`` endpoint that backs the button:

* a runnable PoC is executed against a *local* mock app and the verdict is
  recorded, returned to the page and persisted (so the report shows it too);
* a non-local target is refused by the same fail-closed runner guard — nothing
  is sent and the verdict is honest;
* only an explicit call runs anything (the scan itself never executes a PoC);
* the usual guards: token required, unknown scan/finding, no runnable PoC, and
  an old scan with no recorded scope file.

A throwaway vulnerable server on 127.0.0.1 stands in for a local Juice Shop; no
remote host is ever contacted.
"""

import re
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

import poc
from core.finding import Finding, OwaspCategory, Severity, VerificationStatus
from core.history import ScanRecord
from webui.app import create_app
from webui.runs import RunManager


# --------------------------------------------------------------------------- #
# A deliberately vulnerable local app (reflects XSS raw).
# --------------------------------------------------------------------------- #

class _VulnApp(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        term = (q.get("q") or [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<div>results for {term}</div>".encode())  # raw -> XSS

    def log_message(self, *a):
        pass


@pytest.fixture
def app_port():
    srv = TCPServer(("127.0.0.1", 0), _VulnApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()


@pytest.fixture
def runs():
    return RunManager()


@pytest.fixture
def client(runs):
    client = TestClient(create_app(runs), base_url="http://127.0.0.1")
    token = re.search(r'name="nexus-token" content="([^"]+)"', client.get("/").text).group(1)
    client.headers["X-Nexus-Token"] = token
    return client


def _scope_file(tmp_path, url, *, is_local=False, name="scope.yaml"):
    path = tmp_path / name
    path.write_text(
        "engagement: demo\n"
        "authorized: true\n"
        "targets:\n"
        f"  - {{name: local, type: web, hosts: [{urlsplit(url).hostname}], "
        f"urls: [\"{url}\"], is_local: {str(is_local).lower()}}}\n",
        encoding="utf-8")
    return path


def _xss_finding(url):
    return Finding(
        title="Reflected XSS", severity=Severity.HIGH,
        owasp_category=OwaspCategory.A03_INJECTION, target="local", source_module="dast",
        location=url,
        evidence={"tool": "zap", "instances": [{"uri": url, "method": "GET", "param": "q"}]},
        tags=["CWE-79"])


def _record_with_poc(runs, scope_path, finding):
    poc.annotate([finding])  # attach the (pure) PoC; nothing is run yet
    record = ScanRecord(engagement="demo", targets=["local"], modules=["dast"],
                        scope_path=str(scope_path), results={"local": [finding]})
    runs.history.save(record)
    return record


# --------------------------------------------------------------------------- #
# Happy path: a local PoC runs and the finding is confirmed + persisted.
# --------------------------------------------------------------------------- #

def test_running_a_local_poc_confirms_and_persists(client, runs, tmp_path, app_port):
    url = f"http://127.0.0.1:{app_port}/xss?q=apple"
    scope = _scope_file(tmp_path, f"http://127.0.0.1:{app_port}")
    finding = _xss_finding(url)
    record = _record_with_poc(runs, scope, finding)

    res = client.post(f"/api/scans/{record.id}/verify", json={"finding_id": finding.id})
    assert res.status_code == 200
    returned = res.json()["finding"]
    assert returned["verification"] == "confirmed"
    assert returned["evidence"]["poc"]["run"]["status"] == "ran"
    assert returned["evidence"]["poc"]["run"]["verdict"] == "confirmed"
    assert returned["evidence"]["verification"]["status"] == "confirmed"

    # Persisted: a fresh read (as the page and the report use) shows the verdict.
    reread = client.get(f"/api/scans/{record.id}").json()["findings"][0]
    assert reread["verification"] == "confirmed"
    assert len(RunManager().history.load(record.id).findings) == 1
    assert RunManager().history.load(record.id).findings[0].verification \
        == VerificationStatus.CONFIRMED


# --------------------------------------------------------------------------- #
# Fail-closed: a non-local target is refused and nothing is sent.
# --------------------------------------------------------------------------- #

def test_non_local_target_is_refused_nothing_sent(client, runs, tmp_path):
    url = "https://example.com/xss?q=apple"
    scope = _scope_file(tmp_path, "https://example.com")
    finding = _xss_finding(url)
    record = _record_with_poc(runs, scope, finding)

    with mock.patch("requests.request") as sent:
        res = client.post(f"/api/scans/{record.id}/verify", json={"finding_id": finding.id})
    assert res.status_code == 200
    returned = res.json()["finding"]
    assert returned["verification"] == "unverifiable"
    assert returned["evidence"]["poc"]["run"]["status"] == "refused"
    assert "local" in returned["evidence"]["poc"]["run"]["detail"].lower() \
        or "محلي" in returned["evidence"]["poc"]["run"]["detail"]
    sent.assert_not_called()  # no HTTP request ever left the process
    assert returned["status"] == "open"  # not auto-suppressed by a single click


# --------------------------------------------------------------------------- #
# Guards.
# --------------------------------------------------------------------------- #

def test_verify_needs_token(client, runs, tmp_path, app_port):
    scope = _scope_file(tmp_path, f"http://127.0.0.1:{app_port}")
    finding = _xss_finding(f"http://127.0.0.1:{app_port}/xss?q=a")
    record = _record_with_poc(runs, scope, finding)
    res = client.post(f"/api/scans/{record.id}/verify",
                      json={"finding_id": finding.id}, headers={"X-Nexus-Token": ""})
    assert res.status_code == 403


def test_verify_unknown_scan_and_finding(client, runs, tmp_path, app_port):
    scope = _scope_file(tmp_path, f"http://127.0.0.1:{app_port}")
    finding = _xss_finding(f"http://127.0.0.1:{app_port}/xss?q=a")
    record = _record_with_poc(runs, scope, finding)
    assert client.post("/api/scans/00000000-000000-deadbeef/verify",
                       json={"finding_id": finding.id}).status_code == 404
    assert client.post(f"/api/scans/{record.id}/verify",
                       json={"finding_id": "no-such-id"}).status_code == 404


def test_verify_requires_a_runnable_poc(client, runs, tmp_path, app_port):
    # A SAST finding gets only a manual-text PoC, so the button/endpoint refuses.
    scope = _scope_file(tmp_path, f"http://127.0.0.1:{app_port}")
    finding = Finding(title="eval of user input", severity=Severity.HIGH,
                      owasp_category=OwaspCategory.A03_INJECTION, target="local",
                      source_module="sast", location="app.js:10",
                      evidence={"check_id": "js.eval", "path": "app.js"}, tags=["CWE-95"])
    record = _record_with_poc(runs, scope, finding)
    assert finding.evidence.get("poc", {}).get("runnable") is False
    res = client.post(f"/api/scans/{record.id}/verify", json={"finding_id": finding.id})
    assert res.status_code == 400


def test_verify_needs_a_recorded_scope_file(client, runs, app_port):
    # Scans recorded before scope_path existed cannot be verified from the page.
    finding = _xss_finding(f"http://127.0.0.1:{app_port}/xss?q=a")
    poc.annotate([finding])
    record = ScanRecord(engagement="demo", targets=["local"], modules=["dast"],
                        scope_path=None, results={"local": [finding]})
    runs.history.save(record)
    res = client.post(f"/api/scans/{record.id}/verify", json={"finding_id": finding.id})
    assert res.status_code == 409
