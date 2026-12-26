"""
The bundled semgrep rules against annotated samples (tests/fixtures/rules).

Runs the real semgrep, with local rules only. A comment ``ruleid: X`` means that
rule X must report the next line (``X, Y`` for two), ``ok: X`` that it must not.
"""

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

import knowledge_base
from core.finding import Finding, OwaspCategory, Severity
from core.scope import Scope
from modules.sast import BUNDLED, SastModule

ROOT = Path(__file__).resolve().parent
RULES = [rule for path in sorted((ROOT.parent / "rules" / "nodejs").glob("*.yml"))
         for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]]
NOTE = re.compile(r"\s*(?://|--) (ruleid|ok): ([\w-]+(?:, [\w-]+)*)")

needs_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep is not installed")


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    # Outside "tests/", which semgrep ignores.
    code = tmp_path_factory.mktemp("sample") / "src"
    shutil.copytree(ROOT / "fixtures" / "rules", code)
    # Put together here: key scanners would object to it in the repository.
    (code / "key.js").write_text(f"const k = '{'sk_' + 'live_'}{'a1B2' * 6}';\n", encoding="utf-8")
    scope = Scope.from_dict({"authorized": True, "targets": [
        {"name": "app", "type": "web", "code_path": str(code)}]})
    return code, SastModule({"configs": [BUNDLED]}).run(scope.authorize("app"), scope)


@needs_semgrep
def test_rules_report_exactly_the_marked_lines(scan):
    code, findings = scan
    assert not [f.description for f in findings if "diagnostic" in f.tags]
    found = {(f.evidence["path"], int(f.location.rsplit(":", 1)[1]), f.evidence["check_id"]) for f in findings}
    expected = {("key.js", 1, "nexus-embedded-provider-key")}
    for path in code.iterdir():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            note = NOTE.match(line)
            if note and note.group(1) == "ruleid":
                expected |= {(path.name, number + 1, rule) for rule in note.group(2).split(", ")}
    # Also covers the "ok" lines: anything not marked is a wrong report.
    assert found == expected


@needs_semgrep
def test_secret_values_stay_out_of_the_findings(scan):
    dump = json.dumps([f.to_dict() for f in scan[1]])
    for value in ("Tr0ub4dor", "q8Zr51mmPa", "hunter2", "'top'", "pepper", "a1B2a1B2"):
        assert value not in dump


def test_every_rule_has_samples_and_is_explained():
    notes = [(note.group(1), rule) for path in (ROOT / "fixtures" / "rules").iterdir()
             for line in path.read_text(encoding="utf-8").splitlines() if (note := NOTE.match(line))
             for rule in note.group(2).split(", ")]
    ids = {rule["id"] for rule in RULES}
    assert len(ids) == len(RULES) and all(i.startswith("nexus-") for i in ids)
    assert {rule for _, rule in notes} <= ids
    assert {rule for kind, rule in notes if kind == "ruleid"} == ids - {"nexus-embedded-provider-key"}
    for rule in RULES:
        meta = rule["metadata"]
        category = next(c for c in OwaspCategory if c.value.startswith(meta["owasp"][0][:8]))
        entry = knowledge_base.lookup(Finding(
            title=rule["message"], severity=Severity.LOW, owasp_category=category, target="t",
            source_module="sast", tags=meta["cwe"], evidence={"check_id": rule["id"]}))
        assert entry.owasp is None, f"{rule['id']} only gets the general entry"
