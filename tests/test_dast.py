"""
DAST tests — ZAP and nuclei are never launched.

Canned ZAP JSON / nuclei JSONL are mapped onto the unified Finding schema, and
the module's runners are monkeypatched. Also checks scope post-filtering,
passive-by-default behaviour and graceful degradation.
"""

import json
import subprocess

import pytest

from core.finding import FindingStatus, OwaspCategory, Severity
from core.orchestrator import Orchestrator
from core.scope import Scope, ScopeError
from modules import dast as dast_mod
from modules import dast_env
from modules.dast import DastModule, NucleiRun, parse_nuclei_jsonl, parse_zap_json


@pytest.fixture
def tools_ready(monkeypatch):
    """Docker with the ZAP image, and nuclei with templates."""
    monkeypatch.setattr(dast_env, "check_docker", lambda image: dast_env.Check("zap", "ok", "ok"))
    monkeypatch.setattr(dast_env, "check_nuclei", lambda **kw: dast_env.Check("nuclei", "ok", "ok"))


def make_scope(allow_active=False, urls=("http://127.0.0.1:3000",)):
    return Scope.from_dict({
        "engagement": "t",
        "authorized": True,
        "targets": [{
            "name": "app",
            "type": "web",
            "hosts": ["127.0.0.1"],
            "urls": list(urls),
            "allow_active_scan": allow_active,
        }],
    })


ZAP_REPORT = {
    "@version": "2.15.0",
    "site": [{
        "@name": "http://127.0.0.1:3000",
        "alerts": [
            {
                "pluginid": "40018", "alert": "SQL Injection", "riskcode": "3",
                "confidence": "2", "cweid": "89", "wascid": "19",
                "desc": "<p>SQL injection may be possible.</p>",
                "solution": "<p>Use prepared statements.</p>",
                "reference": "<p>https://owasp.org/www-community/attacks/SQL_Injection</p>",
                "instances": [
                    {"uri": "http://127.0.0.1:3000/rest/user/login", "method": "POST",
                     "param": "email", "attack": "'", "evidence": "SQLITE_ERROR"},
                    {"uri": "http://evil.example.com/x", "method": "GET"},
                ],
            },
            {
                "pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2", "confidence": "3", "cweid": "693",
                "instances": [{"uri": "http://127.0.0.1:3000/", "method": "GET"}],
            },
            {
                "pluginid": "10010", "alert": "Off-site only", "riskcode": "1",
                "confidence": "2", "cweid": "1004",
                "instances": [{"uri": "https://cdn.example.org/lib.js", "method": "GET"}],
            },
            {
                "pluginid": "10096", "alert": "Timestamp Disclosure", "riskcode": "0",
                "confidence": "0", "cweid": "200",
                "instances": [{"uri": "http://127.0.0.1:3000/main.js", "method": "GET"}],
            },
        ],
    }],
}

NUCLEI_LINES = [
    json.dumps({
        "template-id": "CVE-2021-1234", "type": "http",
        "matched-at": "http://127.0.0.1:3000/api/x",
        "info": {"name": "Some CVE", "severity": "critical", "tags": ["cve", "rce"],
                 "classification": {"cve-id": ["cve-2021-1234"], "cvss-score": 9.8},
                 "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-1234"]},
    }),
    json.dumps({
        "template-id": "ssrf-param", "type": "http",
        "matched-at": "http://127.0.0.1:3000/profile/image/url",
        "info": {"name": "SSRF", "severity": "high", "tags": "ssrf,oast"},
    }),
    json.dumps({
        "template-id": "jwt-none", "type": "http", "matcher-name": "alg-none",
        "matched-at": "http://127.0.0.1:3000/rest/user/whoami",
        "info": {"name": "JWT none alg", "severity": "high", "tags": ["jwt"],
                 "classification": {"cwe-id": ["cwe-287"]}},
    }),
    json.dumps({
        "template-id": "offsite", "matched-at": "http://other.host/",
        "info": {"name": "Should be dropped", "severity": "high"},
    }),
    "[INF] not json",
    "",
]


# ---- parsers ---------------------------------------------------------------

def test_zap_maps_severity_owasp_and_location():
    scope = make_scope()
    target = scope.targets["app"]
    findings = {f.title: f for f in parse_zap_json(ZAP_REPORT, target, scope)}

    sqli = findings["SQL Injection"]
    assert sqli.severity == Severity.HIGH
    assert sqli.owasp_category == OwaspCategory.A03_INJECTION
    assert sqli.location == "http://127.0.0.1:3000/rest/user/login"
    assert sqli.remediation == "Use prepared statements."
    assert sqli.description == "SQL injection may be possible."
    assert "CWE-89" in sqli.tags
    assert sqli.references == ["https://owasp.org/www-community/attacks/SQL_Injection"]

    csp = findings["Content Security Policy (CSP) Header Not Set"]
    assert csp.severity == Severity.MEDIUM
    assert csp.owasp_category == OwaspCategory.A05_SECURITY_MISCONFIGURATION


def test_zap_drops_out_of_scope_instances_and_alerts():
    scope = make_scope()
    findings = parse_zap_json(ZAP_REPORT, scope.targets["app"], scope)
    titles = {f.title for f in findings}
    assert "Off-site only" not in titles
    sqli = next(f for f in findings if f.title == "SQL Injection")
    uris = [i["uri"] for i in sqli.evidence["instances"]]
    assert uris == ["http://127.0.0.1:3000/rest/user/login"]
    assert sqli.evidence["instance_count"] == 1


def test_zap_confidence_zero_is_false_positive():
    scope = make_scope()
    findings = parse_zap_json(ZAP_REPORT, scope.targets["app"], scope)
    ts = next(f for f in findings if f.title == "Timestamp Disclosure")
    assert ts.status == FindingStatus.FALSE_POSITIVE


STATS = {"templates": 13000, "requests": 9000, "errors": 40}
NUCLEI_RUN = NucleiRun(NUCLEI_LINES, STATS)


def test_nuclei_maps_and_filters():
    scope = make_scope()
    findings = parse_nuclei_jsonl(NUCLEI_LINES, scope.targets["app"], scope)
    by_id = {f.evidence["check_id"]: f for f in findings}
    assert set(by_id) == {"CVE-2021-1234", "ssrf-param", "jwt-none"}

    cve = by_id["CVE-2021-1234"]
    assert cve.severity == Severity.CRITICAL
    assert cve.owasp_category == OwaspCategory.A06_VULNERABLE_COMPONENTS
    assert cve.cvss_score == 9.8
    assert "CVE-2021-1234" in cve.tags

    assert by_id["ssrf-param"].owasp_category == OwaspCategory.A10_SSRF
    jwt = by_id["jwt-none"]
    assert jwt.owasp_category == OwaspCategory.A07_AUTH_FAILURES
    assert jwt.title == "JWT none alg [alg-none]"


# ---- module ----------------------------------------------------------------

def test_module_runs_both_tools_with_mocks(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule()
    calls = []
    monkeypatch.setattr(dast_mod.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(module, "_run_zap", lambda url, active: calls.append(("zap", url, active)) or ZAP_REPORT)
    monkeypatch.setattr(module, "_run_nuclei", lambda url: calls.append(("nuclei", url)) or NUCLEI_RUN)

    findings = module.run(scope.targets["app"], scope)
    assert ("zap", "http://127.0.0.1:3000", False) in calls
    assert ("nuclei", "http://127.0.0.1:3000") in calls
    assert all(f.source_module == "dast" for f in findings)
    assert {f.evidence.get("tool") for f in findings} == {"zap", "nuclei"}
    assert all(f.evidence.get("scan_mode") == "passive"
               for f in findings if f.evidence.get("tool") == "zap")


@pytest.mark.parametrize("requested,allowed,expected", [
    (False, False, False),
    (True, False, False),   # requested but target did not opt in -> passive
    (False, True, False),   # target allows but not requested -> passive
    (True, True, True),
])
def test_active_scan_requires_request_and_scope_opt_in(monkeypatch, requested, allowed, expected):
    scope = make_scope(allow_active=allowed)
    module = DastModule({"active": requested, "tools": ["zap"]})
    seen = []
    monkeypatch.setattr(module, "_run_zap", lambda url, active: seen.append(active) or {"site": []})
    module.run(scope.targets["app"], scope)
    assert seen == [expected]


def test_scope_yaml_only_literal_true_allows_active():
    scope = Scope.from_dict({"authorized": True, "targets": [
        {"name": "a", "type": "web", "allow_active_scan": "yes"},
        {"name": "b", "type": "web", "allow_active_scan": True},
        {"name": "c", "type": "web"},
    ]})
    assert scope.targets["a"].allow_active_scan is False
    assert scope.targets["b"].allow_active_scan is True
    assert scope.targets["c"].allow_active_scan is False


def test_target_not_in_active_scope_aborts_before_any_tool(monkeypatch):
    # A Target object that the scope passed to the module does not authorize
    # (e.g. from another scope file) must stop the module before any tool runs.
    other = Scope.from_dict({"authorized": True, "targets": [
        {"name": "prod", "type": "web", "urls": ["https://prod.example.com"]}]})
    scope = make_scope()
    module = DastModule()
    monkeypatch.setattr(module, "_run_zap", lambda *a: pytest.fail("ZAP must not run"))
    monkeypatch.setattr(module, "_run_nuclei", lambda *a: pytest.fail("nuclei must not run"))
    with pytest.raises(ScopeError):
        module.run(other.targets["prod"], scope)


def test_unauthorized_scope_aborts_before_any_tool(monkeypatch):
    scope = make_scope()
    scope.authorized = False
    module = DastModule()
    monkeypatch.setattr(module, "_run_zap", lambda *a: pytest.fail("ZAP must not run"))
    monkeypatch.setattr(module, "_run_nuclei", lambda *a: pytest.fail("nuclei must not run"))
    with pytest.raises(ScopeError):
        module.run(scope.targets["app"], scope)


def test_tools_missing_degrade_to_info(monkeypatch):
    scope = make_scope()
    monkeypatch.setattr(dast_mod.shutil, "which", lambda name: None)
    findings = DastModule().run(scope.targets["app"], scope)
    titles = {f.title for f in findings}
    assert "DAST dependency missing: OWASP ZAP" in titles
    assert "DAST dependency missing: nuclei" in titles
    assert all(f.severity == Severity.INFO for f in findings)


def test_no_urls_skips():
    scope = Scope.from_dict({"authorized": True, "targets": [{"name": "app", "type": "web"}]})
    findings = DastModule().run(scope.targets["app"], scope)
    assert len(findings) == 1 and findings[0].title == "DAST skipped: no urls"


def test_zap_command_prefers_local_then_docker(monkeypatch, tmp_path):
    monkeypatch.setattr(dast_mod, "_DOCKER_DESKTOP", False)
    module = DastModule()
    monkeypatch.setattr(dast_mod.shutil, "which",
                        lambda n: "/x/" + n if n == "zap-baseline.py" else None)
    cmd = module._zap_command("http://127.0.0.1:3000", False, tmp_path, "r.json")
    assert cmd[0] == "zap-baseline.py" and "-J" in cmd

    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: "/x/docker" if n == "docker" else None)
    cmd = module._zap_command("http://127.0.0.1:3000", True, tmp_path, "r.json")
    assert cmd[:2] == ["docker", "run"] and "zap-full-scan.py" in cmd
    assert "--network" in cmd and "host" in cmd


def test_zap_on_docker_desktop_reaches_localhost_and_maps_results_back(monkeypatch, tools_ready):
    monkeypatch.setattr(dast_mod, "_DOCKER_DESKTOP", True)
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: "/x/docker" if n == "docker" else None)

    def docker(cmd, cwd, **kwargs):
        assert "--network" not in cmd
        url = cmd[cmd.index("-t") + 1]
        assert url == "http://host.docker.internal:3000"
        report = json.dumps(ZAP_REPORT).replace("http://127.0.0.1:3000", url)
        (cwd / "zap-report.json").write_text(report, encoding="utf-8")

    monkeypatch.setattr(dast_mod, "run_tool", docker)
    assert DastModule()._run_zap("http://127.0.0.1:3000", False) == ZAP_REPORT


def test_only_loopback_urls_are_rewritten_for_docker_desktop():
    assert dast_mod._container_url("http://localhost:80/a?b=1") == "http://host.docker.internal:80/a?b=1"
    assert dast_mod._container_url("https://staging.example.com/a") == "https://staging.example.com/a"


def test_target_that_went_down_is_not_a_clean_scan(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule({"tools": ["nuclei"]})
    monkeypatch.setattr(module, "_run_nuclei", lambda url: NucleiRun([], STATS))
    assert module.run(scope.targets["app"], scope) == []
    answers = iter([True, False])
    monkeypatch.setattr(module, "_answers", lambda url: next(answers))
    finding, = module.run(scope.targets["app"], scope)
    assert "after the nuclei scan" in finding.title and "tool:nuclei" in finding.tags


def test_nothing_is_launched_against_a_target_that_is_down(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule()
    monkeypatch.setattr(module, "_answers", lambda url: False)
    monkeypatch.setattr(module, "_run_zap", lambda *a: pytest.fail("ZAP must not run"))
    monkeypatch.setattr(module, "_run_nuclei", lambda *a: pytest.fail("nuclei must not run"))
    findings = module.run(scope.targets["app"], scope)
    assert [f.title for f in findings] == [
        "Target does not answer, zap did not run", "Target does not answer, nuclei did not run"]


def test_stopped_docker_is_named_and_nuclei_still_runs(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule()
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: None)
    monkeypatch.setattr(dast_env, "check_docker",
                        lambda image: dast_env.Check("zap", "fail", "docker_stopped", "npipe"))
    monkeypatch.setattr(dast_mod, "run_tool", lambda *a, **kw: pytest.fail("no container"))
    monkeypatch.setattr(module, "_run_nuclei", lambda url: NUCLEI_RUN)
    findings = module.run(scope.targets["app"], scope)
    assert findings[0].title == "ZAP did not run: Docker is not ready"
    assert "Start Docker Desktop" in findings[0].description
    assert "tool:zap" in findings[0].tags and len(findings) == 4


def test_windows_never_starts_the_zap_script_itself(monkeypatch, tmp_path):
    monkeypatch.setattr(dast_mod.sys, "platform", "win32")
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: "C:\\x\\" + n)
    cmd = DastModule()._zap_command("http://localhost:3000", False, tmp_path, "r.json")
    assert cmd[:2] == ["docker", "run"]
    assert not any("docker.sock" in part or "npipe" in part for part in cmd)


def test_timeout_also_stops_the_zap_container(monkeypatch, tools_ready):
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: None)
    calls = []

    def docker(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(dast_mod, "run_tool", docker)
    with pytest.raises(subprocess.TimeoutExpired):
        DastModule()._run_zap("http://127.0.0.1:3000", False)
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "-f", name]


def test_preflight_checks_tools_and_targets_without_scanning(monkeypatch, tools_ready):
    scope = make_scope(urls=("http://127.0.0.1:3000", "http://127.0.0.1:4000"))
    module = DastModule()
    monkeypatch.setattr(dast_mod, "use_env_tools", lambda: None)
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: None)
    monkeypatch.setattr(dast_mod, "run_tool", lambda *a, **kw: pytest.fail("must not scan"))
    monkeypatch.setattr(module, "_answers", lambda url: url.endswith("3000"))
    checks = module.preflight([scope.targets["app"]], scope)
    assert [(c.subject, c.code) for c in checks] == [
        ("target", "ok"), ("target", "target_down"), ("zap", "ok"), ("nuclei", "ok")]


def test_preflight_contacts_only_authorized_targets(monkeypatch):
    scope = make_scope()
    scope.authorized = False
    module = DastModule()
    monkeypatch.setattr(module, "_answers", lambda url: pytest.fail("must not connect"))
    with pytest.raises(ScopeError):
        module.preflight([scope.targets["app"]], scope)


def test_incomplete_templates_still_scan_but_are_reported(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule({"tools": ["nuclei"]})
    monkeypatch.setattr(dast_env, "check_nuclei",
                        lambda **kw: dast_env.Check("nuclei", "warn", "nuclei_templates_unfinished"))
    monkeypatch.setattr(module, "_run_nuclei", lambda url: NUCLEI_RUN)
    findings = module.run(scope.targets["app"], scope)
    assert findings[0].title == "nuclei ran with incomplete templates" and len(findings) == 4


def test_nuclei_command_is_safe_by_default():
    cmd = DastModule()._nuclei_command("http://127.0.0.1:3000")
    assert "-no-interactsh" in cmd
    assert set(cmd[cmd.index("-etags") + 1].split(",")) >= {
        "dos", "osint", "token-spray", "creds-stuffing", "fuzz", "bruteforce", "local"}
    assert "-silent" not in cmd and "-stats-json" in cmd and "-no-stdin" in cmd
    assert "-no-mhe" in cmd  # or errors of single templates end the scan with no results
    assert cmd[cmd.index("-u") + 1] == "http://127.0.0.1:3000"


def test_orchestrator_runs_dast_for_web_target(monkeypatch, tools_ready):
    scope = make_scope()
    module = DastModule({"tools": ["nuclei"]})
    monkeypatch.setattr(dast_mod.shutil, "which", lambda n: "/x/" + n)
    monkeypatch.setattr(module, "_run_nuclei", lambda url: NUCLEI_RUN)
    results = Orchestrator(scope, [module]).run(["app"])
    assert len(results["app"]) == 3


# ---- what nuclei really did ----------------------------------------------

# Printed by nuclei 3.11.1 on stderr (the numbers of the second one are made up).
NOTHING_STATS = ('{"duration":"0:00:00","errors":"0","hosts":"n/a","matched":"0","percent":"9223372036854775808",'
                 '"requests":"0","rps":"9223372036854775808","startedAt":"0001-01-01T00:00:00Z",'
                 '"templates":"n/a","total":"0"}\n')
GOOD_STATS = ('{"duration":"0:01:00","errors":"3","hosts":"1","templates":"13131","requests":"50","total":"9000"}\n'
              '[WRN] [x] Could not execute step\n'
              '{"duration":"0:12:00","errors":"40","hosts":"1","templates":"13131","requests":"8900","total":"9000"}\n'
              '[INF] Scan completed in 12m. No results found.\n')
NO_TEMPLATES = "[ERR] Could not read nuclei-ignore file: x\n" + NOTHING_STATS + (
    "[INF] Scan completed in 1ms. No results found.\n"
    "[FTL] Could not run nuclei: no templates provided for scan\n")


def scan_nuclei(monkeypatch, code=0, out="", err="", raises=None):
    def run(cmd, **kwargs):
        if raises:
            raise raises
        return subprocess.CompletedProcess(cmd, code, out, err)
    monkeypatch.setattr(dast_mod, "run_tool", run)
    monkeypatch.setattr(DastModule, "_answers", lambda self, url: True)
    scope = make_scope()
    orchestrator = Orchestrator(scope, [DastModule({"tools": ["nuclei"]})])
    findings = orchestrator.run(["app"])["app"]
    notes = [f for f in findings if "diagnostic" in f.tags]
    return notes, len(findings) - len(notes), orchestrator


def test_real_zero_is_recorded_with_its_counts(monkeypatch, tools_ready):
    notes, found, orchestrator = scan_nuclei(monkeypatch, err=GOOD_STATS)
    assert (notes, found) == ([], 0)
    assert orchestrator.tool_runs == {"app": [{
        "tool": "nuclei", "url": "http://127.0.0.1:3000", "findings": 0,
        "templates": 13131, "requests": 8900, "errors": 40}]}
    assert "nuclei" in orchestrator.coverage["app"]


@pytest.mark.parametrize("code,err,title,text", [
    (1, NO_TEMPLATES, "nuclei did not finish", "no templates provided for scan"),
    (0, NOTHING_STATS, "nuclei checked nothing", "0 templates"),
    (0, "", "nuclei did not say what it checked", ""),
    (0, GOOD_STATS.replace('"errors":"40"', '"errors":"8000"'), "Most nuclei requests failed", "8000 of 8900"),
])
def test_empty_result_that_is_no_real_zero(monkeypatch, tools_ready, code, err, title, text):
    (note,), found, orchestrator = scan_nuclei(monkeypatch, code=code, err=err)
    assert note.title == title and text in note.description and found == 0
    assert "nuclei" not in orchestrator.coverage["app"]  # so nothing counts as fixed


def test_findings_before_a_crash_or_timeout_are_kept(monkeypatch, tools_ready):
    out = "\n".join(NUCLEI_LINES)
    (note,), found, _ = scan_nuclei(monkeypatch, code=2, out=out, err="panic: out of memory\n")
    assert found == 3 and "out of memory" in note.description
    # Bytes, as Python hands them over on Linux.
    late = subprocess.TimeoutExpired("nuclei", 3600, output=out.encode(), stderr=GOOD_STATS.encode())
    (note,), found, _ = scan_nuclei(monkeypatch, raises=late)
    assert found == 3 and "3600 seconds" in note.description and "13131 templates" in note.description
