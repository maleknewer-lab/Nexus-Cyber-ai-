"""Web UI tests. Modules are replaced by fakes; nothing is scanned."""

import re
import threading
from unittest import mock

import pytest
from fastapi.testclient import TestClient

import nexus_web
from core.finding import Finding, OwaspCategory, Severity
from core.module_base import Module
from core.scope import ScopeError, TargetType
from modules.dast import DastModule
from modules.dast_env import _MESSAGES, Check
from webui.app import create_app
from webui.runs import RunManager

SCOPE = """
engagement: demo
authorized: {authorized}
targets:
  - {{name: web1, type: web, hosts: [localhost], urls: ["http://localhost:1"], allow_active_scan: true}}
  - {{name: web2, type: web, hosts: [localhost], urls: ["http://localhost:2"]}}
"""


class FakeModule(Module):
    supported_types = (TargetType.WEB,)

    def __init__(self, name="recon", error=None, gate=None):
        super().__init__()
        self.name, self.error, self.gate = name, error, gate

    def run(self, target, scope):
        self.log.info("fake scan of %s", target.name)
        if self.gate:
            assert self.gate.wait(5)
        if self.error:
            raise self.error
        return [Finding(title="<b>x</b>", severity=Severity.HIGH,
                        owasp_category=OwaspCategory.A03_INJECTION,
                        target=target.name, source_module=self.name)]


@pytest.fixture
def scope_file(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text(SCOPE.format(authorized="true"), encoding="utf-8")
    return path


@pytest.fixture
def runs():
    return RunManager()


@pytest.fixture
def client(runs):
    client = TestClient(create_app(runs), base_url="http://127.0.0.1")
    token = re.search(r'name="nexus-token" content="([^"]+)"', client.get("/").text).group(1)
    client.headers["X-Nexus-Token"] = token
    return client


@pytest.fixture
def pipeline(monkeypatch):
    """Replace the module pipeline; returns a setter and records parsed args."""
    state = mock.Mock(modules=[FakeModule()], args=None)

    def build(args):
        state.args = args
        return state.modules

    monkeypatch.setattr("webui.runs.build_modules", build)
    return state


def body(scope_file, **over):
    return {"scope": str(scope_file), "targets": ["web1"], "modules": ["recon"], **over}


# ---- access control ------------------------------------------------------

@pytest.mark.parametrize("path", ["/api/scopes", "/api/scope?path=x", "/api/run", "/api/scans", "/api/scans/x", "/api/scans/x/json"])
def test_api_needs_token(client, path):
    assert client.get(path, headers={"X-Nexus-Token": "wrong"}).status_code == 403


def test_start_needs_token(client, runs, pipeline, scope_file):
    res = client.post("/api/run", json=body(scope_file), headers={"X-Nexus-Token": ""})
    assert res.status_code == 403
    assert runs.current is None


def test_foreign_host_header_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_server_binds_loopback_only(monkeypatch):
    run = mock.Mock()
    monkeypatch.setattr(nexus_web.uvicorn, "run", run)
    monkeypatch.setattr(nexus_web.os, "chdir", lambda path: None)
    monkeypatch.setenv("PATH", "")
    assert nexus_web.main(["--no-browser", "--port", "9999"]) == 0
    assert run.call_args.kwargs["host"] == "127.0.0.1"
    with pytest.raises(SystemExit):
        nexus_web.main(["--host", "0.0.0.0"])


def test_page_placeholders_filled(client):
    res = client.get("/")
    assert "__TOKEN__" not in res.text and "__NONCE__" not in res.text
    assert "default-src 'none'" in res.headers["content-security-policy"]
    assert "innerHTML =" not in res.text


# ---- scope ---------------------------------------------------------------

def test_scope_listing(client, scope_file):
    data = client.get("/api/scope", params={"path": f'"{scope_file}"'}).json()
    assert data["authorized"] is True
    assert [(t["name"], t["allow_active_scan"]) for t in data["targets"]] == [("web1", True), ("web2", False)]
    assert "scope/scope.example.yaml" in client.get("/api/scopes").json()["files"]


@pytest.mark.parametrize("content", [None, "a: [", "- just\n- a list", "text", b"\xff\xfe\x00"])
def test_bad_scope_file_is_a_clean_error(client, tmp_path, content):
    path = tmp_path / "bad.yaml"
    if content is not None:
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    assert client.get("/api/scope", params={"path": str(path)}).status_code == 400


# ---- runs ----------------------------------------------------------------

def test_full_run_and_report(client, runs, pipeline, scope_file):
    res = client.post("/api/run", json=body(scope_file, targets=["web1", "web2"], modules=["dast", "recon"]))
    assert res.status_code == 202
    runs.wait(5)

    run = client.get("/api/run").json()["run"]
    assert run["state"] == "done" and run["error"] is None
    recon = [s for s in run["steps"] if s["module"] == "recon"]
    assert [(s["target"], s["state"], s["count"]) for s in recon] == [("web1", "done", 1), ("web2", "done", 1)]
    assert any("fake scan of web1" in line for line in run["log"])
    assert client.get("/api/run", params={"since": run["log_next"]}).json()["run"]["log"] == []

    report = client.get(f"/api/scans/{run['id']}/json").json()
    assert set(report) == {"web1", "web2"}
    assert report["web1"][0]["severity"] == "high"
    assert report["web1"][0]["cvss_score"] is not None  # analysis layer ran

    assert pipeline.args.skip_module == ["sast", "authz", "finance", "sca"]
    assert pipeline.args.dast_active is False


def test_module_failure_is_visible(client, runs, pipeline, scope_file):
    pipeline.modules = [FakeModule(error=RuntimeError("boom")), FakeModule("sast")]
    client.post("/api/run", json=body(scope_file, modules=["recon", "sast"]))
    runs.wait(5)
    run = client.get("/api/run").json()["run"]
    assert run["state"] == "done"
    assert [s["state"] for s in run["steps"]] == ["failed", "done"]
    assert any("boom" in line for line in run["log"])


def test_scope_violation_aborts(client, runs, pipeline, scope_file):
    pipeline.modules = [FakeModule(error=ScopeError("outside"))]
    client.post("/api/run", json=body(scope_file, targets=["web1", "web2"]))
    runs.wait(5)
    run = client.get("/api/run").json()["run"]
    assert (run["state"], run["error"]) == ("aborted", "outside")
    assert [s["state"] for s in run["steps"]] == ["failed", "pending"]


def test_only_one_run_at_a_time(client, runs, pipeline, scope_file):
    gate = threading.Event()
    pipeline.modules = [FakeModule(gate=gate)]
    try:
        assert client.post("/api/run", json=body(scope_file)).status_code == 202
        assert client.post("/api/run", json=body(scope_file)).status_code == 409
        assert client.get(f"/api/scans/{runs.current.record.id}").status_code == 404
    finally:
        gate.set()
    runs.wait(5)
    assert client.get("/api/run").json()["run"]["state"] == "done"


@pytest.mark.parametrize("over, code", [
    ({"targets": ["not-listed"]}, 403),
    ({"targets": []}, 400),
    ({"modules": []}, 400),
    ({"modules": ["exploit"]}, 422),
])
def test_invalid_requests_start_nothing(client, runs, pipeline, scope_file, over, code):
    assert client.post("/api/run", json=body(scope_file, **over)).status_code == code
    assert runs.current is None


def test_unauthorized_scope_refused(client, runs, pipeline, scope_file):
    scope_file.write_text(SCOPE.format(authorized="false"), encoding="utf-8")
    assert client.post("/api/run", json=body(scope_file)).status_code == 403
    assert runs.current is None


def test_active_scan_stays_gated_by_scope(client, runs, monkeypatch, scope_file):
    """Uses the real DAST module: the toggle alone must not enable attacks."""
    seen = []
    monkeypatch.setattr(DastModule, "_run_zap",
                        lambda self, url, active: seen.append((url, active)) or {"site": []})
    monkeypatch.setattr(DastModule, "_nuclei", lambda *a: [])
    client.post("/api/run", json=body(scope_file, targets=["web1", "web2"], modules=["dast"], active=True))
    runs.wait(5)
    assert seen == [("http://localhost:1", True), ("http://localhost:2", False)]


# ---- history, report and false positives ---------------------------------

def scan_once(client, runs, scope_file, **over):
    client.post("/api/run", json=body(scope_file, **over))
    runs.wait(5)
    return client.get("/api/run").json()["run"]["id"]


def test_scans_are_recorded_and_compared(client, runs, pipeline, scope_file):
    first = scan_once(client, runs, scope_file)
    assert client.get(f"/api/scans/{first}").json()["diff"] is None
    second = scan_once(client, runs, scope_file)
    assert [s["id"] for s in client.get("/api/scans").json()["scans"]] == [second, first]

    data = client.get(f"/api/scans/{second}").json()
    assert data["base"] == first
    assert data["diff"]["counts"]["persisting"] == 1
    assert data["findings"][0]["change"] == "persisting"
    assert data["kb"][data["findings"][0]["kb"]]["fix"]
    assert client.get(f"/api/scans/{second}", params={"base": "none"}).json()["diff"] is None
    assert client.get(f"/api/scans/{second}", params={"base": "../x"}).status_code == 404
    # A new server process still knows both scans.
    assert len(RunManager().history.list()) == 2


def test_false_positive_carries_over_to_the_next_scan(client, runs, pipeline, scope_file):
    first = scan_once(client, runs, scope_file)
    fp = client.get(f"/api/scans/{first}").json()["findings"][0]["fingerprint"]
    url = f"/api/scans/{first}/false-positives"
    assert client.post(url, json={"fingerprint": "nope"}).status_code == 404
    assert client.post(url, json={"fingerprint": fp}, headers={"X-Nexus-Token": ""}).status_code == 403
    assert client.post(url, json={"fingerprint": fp, "reason": "test page"}).status_code == 201

    second = scan_once(client, runs, scope_file)
    finding = client.get(f"/api/scans/{second}").json()["findings"][0]
    assert (finding["status"], finding["user_mark"]) == ("false_positive", True)

    assert client.delete(f"/api/false-positives/{fp}").status_code == 204
    assert client.delete(f"/api/false-positives/{fp}").status_code == 404
    assert client.get(f"/api/scans/{second}").json()["findings"][0]["status"] == "open"


def test_report_link_works_without_header_but_only_as_signed(client, runs, pipeline, scope_file):
    first = scan_once(client, runs, scope_file)
    second = scan_once(client, runs, scope_file)
    link = client.get(f"/api/scans/{second}").json()["report_url"]
    del client.headers["X-Nexus-Token"]

    page = client.get(link)
    assert page.status_code == 200 and "&lt;b&gt;x&lt;/b&gt;" in page.text
    assert "attachment" in client.get(link + "&download=1").headers["content-disposition"]
    assert client.get(link.replace(second, first, 1)).status_code == 403
    assert client.get(link.replace(f"base={first}", "base=none")).status_code == 403
    assert client.get(f"/report/{second}").status_code == 403


def test_results_survive_a_failed_save(client, runs, pipeline, scope_file, monkeypatch):
    monkeypatch.setattr("core.history.write_private", mock.Mock(side_effect=OSError("disk full")))
    scan_id = scan_once(client, runs, scope_file)
    assert client.get("/api/scans").json()["scans"] == []
    assert len(client.get(f"/api/scans/{scan_id}").json()["findings"]) == 1
    assert any("disk full" in line for line in client.get("/api/run").json()["run"]["log"])


# ---- DAST readiness ------------------------------------------------------

def test_preflight_reports_checks(client, scope_file, monkeypatch):
    seen = []

    def preflight(self, targets, scope):
        seen.extend(t.name for t in targets)
        return [Check("zap", "fail", "docker_stopped", "npipe")]

    monkeypatch.setattr(DastModule, "preflight", preflight)
    res = client.post("/api/preflight", json={"scope": str(scope_file), "targets": ["web1"]})
    assert res.status_code == 200 and seen == ["web1"]
    assert res.json()["checks"] == [{"subject": "zap", "state": "fail", "code": "docker_stopped",
                                     "detail": "npipe", "command": None}]


def test_preflight_is_guarded(client, scope_file, monkeypatch):
    monkeypatch.setattr(DastModule, "preflight", lambda *a: pytest.fail("must not run"))
    req = {"scope": str(scope_file), "targets": ["web1"]}
    assert client.post("/api/preflight", json=req, headers={"X-Nexus-Token": ""}).status_code == 403
    assert client.post("/api/preflight", json={**req, "targets": ["other"]}).status_code == 403
    scope_file.write_text(SCOPE.format(authorized="false"), encoding="utf-8")
    assert client.post("/api/preflight", json=req).status_code == 403


def test_page_explains_every_check_code(client):
    page = client.get("/").text
    for code in _MESSAGES:
        assert re.search(rf"^  {code}: \"", page, re.M), code
