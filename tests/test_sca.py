"""
SCA tests — npm audit and osv-scanner are never actually invoked.

Canned tool JSON is mapped onto the unified Finding schema; subprocess and the
runners are monkeypatched. Also checks that the target checkout is never
modified, cross-tool merging, and graceful degradation.
"""

import json
import subprocess
from pathlib import Path

from core.finding import OwaspCategory, Severity
from core.scope import Scope
from modules import sca as sca_mod
from modules.sca import ScaModule, find_manifests, merge_duplicates, parse_npm_audit_json, parse_osv_json

NPM_AUDIT = {
    "auditReportVersion": 2,
    "vulnerabilities": {
        "jsonwebtoken": {
            "name": "jsonwebtoken", "severity": "high", "isDirect": True,
            "via": [{
                "source": 1097690, "name": "jsonwebtoken", "dependency": "jsonwebtoken",
                "title": "jsonwebtoken unrestricted key type could lead to legacy keys usage",
                "url": "https://github.com/advisories/GHSA-8cf7-32gw-wr33",
                "severity": "high", "cwe": ["CWE-327"],
                "cvss": {"score": 8.1}, "range": "<9.0.0",
            }],
            "effects": ["express-jwt"], "range": "<=8.5.1",
            "nodes": ["node_modules/jsonwebtoken"],
            "fixAvailable": {"name": "jsonwebtoken", "version": "9.0.2", "isSemVerMajor": True},
        },
        "express-jwt": {
            "name": "express-jwt", "severity": "high", "isDirect": True,
            "via": ["jsonwebtoken"], "effects": [], "range": "<=7.7.7",
            "nodes": ["node_modules/express-jwt"], "fixAvailable": True,
        },
        "sanitize-html": {
            "name": "sanitize-html", "severity": "moderate", "isDirect": True,
            "via": [{
                "source": 1, "name": "sanitize-html", "title": "XSS in sanitize-html",
                "url": "https://github.com/advisories/GHSA-cgfm-xwp7-2cvr",
                "severity": "moderate", "cwe": ["CWE-79"], "cvss": {"score": 0}, "range": "<2.12.1",
            }],
            "fixAvailable": True,
        },
    },
    "metadata": {"vulnerabilities": {"high": 2, "moderate": 1}},
}

OSV = {
    "results": [{
        "source": {"path": "/src/app/package-lock.json", "type": "lockfile"},
        "packages": [{
            "package": {"name": "jsonwebtoken", "version": "0.4.0", "ecosystem": "npm"},
            "vulnerabilities": [{
                "id": "GHSA-8cf7-32gw-wr33", "aliases": ["CVE-2022-23539"],
                "summary": "jsonwebtoken unrestricted key type",
                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-327"]},
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2022-23539"}],
            }, {
                "id": "GHSA-27h2-hvpr-p74q", "aliases": ["CVE-2022-23540"],
                "summary": "jsonwebtoken insecure default algorithm",
                "database_specific": {"severity": "CRITICAL"},
            }],
            "groups": [{"ids": ["GHSA-8cf7-32gw-wr33", "CVE-2022-23539"], "max_severity": "8.1"},
                       {"ids": ["GHSA-27h2-hvpr-p74q"], "max_severity": "9.1"}],
        }],
    }],
}


def make_scope(code_path=None):
    return Scope.from_dict({"authorized": True, "targets": [{
        "name": "app", "type": "web", "hosts": ["localhost"],
        "code_path": str(code_path) if code_path else None,
    }]})


def test_npm_audit_parse():
    target = make_scope().targets["app"]
    findings = parse_npm_audit_json(NPM_AUDIT, target, "package.json")
    # express-jwt's via is just a package name -> transitive, not re-reported.
    assert len(findings) == 2
    jwt = next(f for f in findings if f.evidence["package"] == "jsonwebtoken")
    assert jwt.owasp_category == OwaspCategory.A06_VULNERABLE_COMPONENTS
    assert jwt.severity == Severity.HIGH
    assert jwt.cvss_score == 8.1
    assert jwt.evidence["check_id"] == "GHSA-8cf7-32gw-wr33"
    assert "CWE-327" in jwt.tags
    assert jwt.remediation == "Upgrade to jsonwebtoken@9.0.2 (semver-major)"
    assert jwt.location == "package.json (jsonwebtoken)"
    sanitize = next(f for f in findings if f.evidence["package"] == "sanitize-html")
    assert sanitize.severity == Severity.MEDIUM
    assert sanitize.cvss_score is None  # npm's 0 score means "not scored"


def test_osv_parse(tmp_path):
    target = make_scope().targets["app"]
    findings = parse_osv_json(OSV, target)
    assert len(findings) == 2
    first = findings[0]
    assert first.evidence["version"] == "0.4.0"
    assert first.cvss_score == 8.1
    assert "CVE-2022-23539" in first.tags
    assert findings[1].severity == Severity.CRITICAL
    assert all(f.owasp_category == OwaspCategory.A06_VULNERABLE_COMPONENTS for f in findings)


def test_merge_duplicates_across_tools():
    target = make_scope().targets["app"]
    merged = merge_duplicates(
        parse_npm_audit_json(NPM_AUDIT, target) + parse_osv_json(OSV, target))
    # jsonwebtoken GHSA-8cf7 reported by both -> merged; plus GHSA-27h2 and sanitize-html.
    assert len(merged) == 3
    jwt = next(f for f in merged if f.evidence["check_id"] == "GHSA-8cf7-32gw-wr33")
    assert jwt.evidence["tool"] == "npm-audit+osv-scanner"
    assert jwt.evidence["version"] == "0.4.0"
    assert "CVE-2022-23539" in jwt.tags


def test_find_manifests_skips_node_modules(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text("{}")
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package.json").write_text("{}")
    found = sorted(p.relative_to(tmp_path).as_posix() for p in find_manifests(tmp_path))
    assert found == ["frontend/package.json", "package.json"]


def test_module_run_with_mocked_tools(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text("{}")
    scope = make_scope(tmp_path)
    module = ScaModule()
    monkeypatch.setattr(sca_mod.shutil, "which", lambda n: "/x/" + n)
    monkeypatch.setattr(module, "_run_npm_audit", lambda d: NPM_AUDIT)
    monkeypatch.setattr(module, "_run_osv", lambda root: OSV)
    findings = module.run(scope.targets["app"], scope)
    assert len(findings) == 3
    assert all(f.source_module == "sca" for f in findings)


def plain(cmd):
    """The command without the folder and ending that Windows needs: npm for C:\\...\\npm.CMD."""
    return [Path(cmd[0]).stem, *cmd[1:]]


def test_npm_audit_never_touches_checkout(monkeypatch, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "package.json").write_text('{"name": "x", "dependencies": {"lodash": "4.17.4"}}')
    before = sorted(p.name for p in src.iterdir())
    calls = []

    def fake_run(cmd, cwd=None, **kw):
        cmd = plain(cmd)
        calls.append((cmd[:2], str(cwd)))
        if cmd[:2] == ["npm", "install"]:
            assert "--ignore-scripts" in cmd and "--package-lock-only" in cmd
            (cwd / "package-lock.json").write_text("{}")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, json.dumps(NPM_AUDIT), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    data = ScaModule()._run_npm_audit(src)
    assert "vulnerabilities" in data
    assert [c[0] for c in calls] == [["npm", "install"], ["npm", "audit"]]
    assert all(cwd != str(src) for _, cwd in calls)       # ran in a temp copy
    assert sorted(p.name for p in src.iterdir()) == before  # no lockfile written


def test_existing_lockfile_skips_generation(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text("{}")
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: calls.append(plain(cmd)[:2])
                        or subprocess.CompletedProcess(cmd, 0, '{"vulnerabilities": {}}', ""))
    ScaModule()._run_npm_audit(tmp_path)
    assert calls == [["npm", "audit"]]


def test_tools_missing_degrade_to_info(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text("{}")
    scope = make_scope(tmp_path)
    monkeypatch.setattr(sca_mod.shutil, "which", lambda n: None)
    findings = ScaModule().run(scope.targets["app"], scope)
    assert {f.title for f in findings} == {
        "SCA dependency missing: npm", "SCA dependency missing: osv-scanner"}
    assert all(f.severity == Severity.INFO for f in findings)


def test_no_code_path_skips():
    scope = make_scope()
    findings = ScaModule().run(scope.targets["app"], scope)
    assert findings[0].title == "SCA skipped: no code_path"


def test_npm_audit_failure_is_reported_not_raised(monkeypatch, tmp_path):
    (tmp_path / "package.json").write_text("{}")
    scope = make_scope(tmp_path)
    module = ScaModule({"tools": ["npm-audit"]})
    monkeypatch.setattr(sca_mod.shutil, "which", lambda n: "/x/" + n)

    def boom(d):
        raise RuntimeError("registry unreachable")

    monkeypatch.setattr(module, "_run_npm_audit", boom)
    findings = module.run(scope.targets["app"], scope)
    assert findings[0].title == "npm audit failed"
    assert "registry unreachable" in findings[0].description


def test_development_packages_are_marked(monkeypatch, tmp_path):
    lock = {"packages": {"node_modules/vitest": {"dev": True}, "node_modules/sanitize-html": {},
                         "node_modules/vitest/node_modules/sanitize-html": {"dev": True}, "node_modules/maybe": {"devOptional": True}}}
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))

    def vuln(name, *nodes):
        return {"nodes": list(nodes), "via": [{"name": name, "title": "t", "severity": "high",
                                                "url": f"https://github.com/advisories/GHSA-{name}"}]}

    report = {"vulnerabilities": {
        "vitest": vuln("vitest", "node_modules/vitest"),
        # Installed twice, once for production.
        "sanitize-html": vuln("sanitize-html", "node_modules/sanitize-html", "node_modules/vitest/node_modules/sanitize-html"),
        "maybe": vuln("maybe", "node_modules/maybe"),
        "unknown": vuln("unknown", "node_modules/unknown"),
    }}
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, json.dumps(report), ""))
    findings = parse_npm_audit_json(ScaModule()._run_npm_audit(tmp_path), make_scope().targets["app"])
    assert {f.evidence["package"]: f.evidence["used_in"] for f in findings} == {
        "vitest": "development", "sanitize-html": "production", "maybe": "production", "unknown": None}
    assert [f.evidence["package"] for f in findings if sca_mod.DEV_TAG in f.tags] == ["vitest"]


def test_production_wins_when_a_package_is_used_for_both():
    def osv(groups):
        data = json.loads(json.dumps(OSV))
        if groups:
            data["results"][0]["packages"][0]["dependency_groups"] = groups
        return parse_osv_json(data, make_scope().targets["app"])[:1]

    assert osv(["dev"])[0].evidence["used_in"] == "development"
    assert osv(["dev", "optional"])[0].evidence["used_in"] == "production"
    for pair in ((["dev"], None), (None, ["dev"])):
        merged = merge_duplicates([f for groups in pair for f in osv(groups)])
        assert len(merged) == 1
        assert merged[0].evidence["used_in"] == "production" and sca_mod.DEV_TAG not in merged[0].tags
