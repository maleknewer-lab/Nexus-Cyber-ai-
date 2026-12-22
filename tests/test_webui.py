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

@pytest.mark.parametrize("path", ["/api/scopes", "/api/scope?path=x", "/api/run", "/api/report"])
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
    assert client.get("/api/report").status_code == 409
    res = client.post("/api/run", json=body(scope_file, targets=["web1", "web2"], modules=["dast", "recon"]))
    assert res.status_code == 202
    runs.wait(5)

    run = client.get("/api/run").json()["run"]
    assert run["state"] == "done" and run["error"] is None
    recon = [s for s in run["steps"] if s["module"] == "recon"]
    assert [(s["target"], s["state"], s["count"]) for s in recon] == [("web1", "done", 1), ("web2", "done", 1)]
    assert any("fake scan of web1" in line for line in run["log"])
    assert client.get("/api/run", params={"since": run["log_next"]}).json()["run"]["log"] == []

    report = client.get("/api/report").json()
    assert set(report) == {"web1", "web2"}
    assert report["web1"][0]["severity"] == "high"
    assert report["web1"][0]["cvss_score"] is not None  # analysis layer ran

    assert pipeline.args.skip_module == ["sast", "sca"]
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
        assert client.get("/api/report").status_code == 409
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
