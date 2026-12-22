"""
SAST tests — semgrep is never actually invoked.

The subprocess call is monkeypatched; we assert that canned semgrep JSON maps
onto the unified Finding schema (severity, OWASP category, location) and that
the module degrades gracefully with no code_path.
"""

from core.finding import OwaspCategory, Severity
from core.scope import Scope
from modules.sast import SastModule, parse_semgrep_json


SEMGREP_JSON = {
    "results": [
        {
            "check_id": "javascript.express.security.injection.tainted-sql-string",
            "path": "src/db.js",
            "start": {"line": 42},
            "extra": {
                "message": "Detected SQL string concatenation with a non-literal variable.",
                "severity": "ERROR",
                "lines": "db.query('SELECT * FROM u WHERE id=' + req.params.id)",
                "metadata": {
                    "owasp": ["A03:2021 - Injection"],
                    "cwe": ["CWE-89"],
                    "confidence": "HIGH",
                    "references": ["https://owasp.org/Top10/A03_2021-Injection/"],
                },
            },
        },
        {
            "check_id": "generic.secrets.hardcoded",
            "path": "node_modules/leftpad/index.js",
            "start": {"line": 3},
            "extra": {
                "message": "Hardcoded secret.",
                "severity": "WARNING",
                "metadata": {"owasp": ["A07:2021 - Identification and Authentication Failures"]},
            },
        },
    ]
}


def web_target_scope(tmp_path, code_path=None):
    return Scope.from_dict({
        "engagement": "t",
        "authorized": True,
        "targets": [{
            "name": "app",
            "type": "web",
            "hosts": ["localhost"],
            "code_path": str(code_path) if code_path else None,
        }],
    })


def test_parse_maps_severity_and_owasp():
    scope = Scope.from_dict({"authorized": True, "targets": [{"name": "app", "type": "web"}]})
    target = scope.get_target("app")
    findings = parse_semgrep_json(SEMGREP_JSON, target)
    assert len(findings) == 2
    sqli = findings[0]
    assert sqli.severity == Severity.HIGH
    assert sqli.owasp_category == OwaspCategory.A03_INJECTION
    assert sqli.location == "src/db.js:42"
    assert sqli.target == "app"
    assert "CWE-89" in sqli.tags


def test_module_runs_with_monkeypatched_semgrep(tmp_path, monkeypatch):
    code = tmp_path / "app"
    code.mkdir()
    scope = web_target_scope(tmp_path, code_path=code)
    target = scope.get_target("app")

    module = SastModule()
    monkeypatch.setattr(module, "_run_semgrep", lambda path: SEMGREP_JSON)
    monkeypatch.setattr("modules.sast.shutil.which", lambda name: "/usr/bin/semgrep")
    findings = module.run(target, scope)
    assert len(findings) == 2


def test_no_code_path_degrades_gracefully():
    scope = web_target_scope(None)
    target = scope.get_target("app")
    findings = SastModule().run(target, scope)
    assert len(findings) == 1
    assert "no code_path" in findings[0].title.lower()
    assert findings[0].severity == Severity.INFO


def test_code_is_read_from_file_when_semgrep_withholds_it(tmp_path):
    (tmp_path / "src").mkdir()
    source = tmp_path / "src" / "a.js"
    source.write_text("// one\n  const password = \"hunter2 it's\";\n", encoding="utf-8")
    target = web_target_scope(tmp_path, tmp_path).authorize("app")

    def finding(line, cwe):
        return parse_semgrep_json({"results": [{
            "check_id": "r", "path": str(source), "start": {"line": line}, "end": {"line": line},
            "extra": {"message": "m", "lines": "requires login", "metadata": {"cwe": [cwe]}},
        }]}, target)[0]

    plain, secret = finding(2, "CWE-79"), finding(2, "CWE-798: Hard-coded Credentials")
    assert plain.evidence["code"] == "const password = \"hunter2 it's\";"
    assert secret.evidence["code"] == 'const password = "***";'
    assert plain.evidence["path"] == "src/a.js"
    # Same code further down keeps its hash.
    source.write_text("\n\n\nconst password = \"hunter2 it's\";\n", encoding="utf-8")
    assert finding(4, "CWE-79").evidence["code_hash"] == plain.evidence["code_hash"]


def test_semgrep_errors_are_reported_as_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: name)
    monkeypatch.setattr(SastModule, "_run_semgrep", lambda self, path: {
        "results": [], "errors": [{"level": "error", "message": "invalid configuration"}, {"level": "warn"}]})
    scope = web_target_scope(tmp_path, tmp_path)
    finding, = SastModule().run(scope.authorize("app"), scope)
    assert "diagnostic" in finding.tags and "invalid configuration" in finding.description
