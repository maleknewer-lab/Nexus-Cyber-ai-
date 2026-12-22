"""Fingerprints, scan history, comparison and false-positive marks."""

import copy
import json

import pytest

from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from core.fingerprint import fingerprint
from core.history import ScanHistory, ScanRecord, compare
from core.module_base import Module
from core.orchestrator import Orchestrator
from core.scope import Scope, ScopeError, TargetType
from core.suppressions import SuppressionStore
from modules.analysis import AnalysisLayer
from modules.dast import DastModule, parse_zap_json
from modules.sast import SastModule
from modules.sca import ScaModule

SEMGREP = {"app": {"semgrep": ["p/nodejs"]}}


def sast(code="eval(x)", line=1, path="src/a.js", sev=Severity.HIGH, check="rule.eval", target="app"):
    return Finding(
        title="Use of eval", severity=sev, owasp_category=OwaspCategory.A03_INJECTION,
        target=target, source_module="sast", location=f"{path}:{line}", tags=[check, "CWE-95"],
        evidence={"check_id": check, "path": path, "code": code, "code_hash": code})


def zap(affected, target="app"):
    return Finding(
        title="XSS", severity=Severity.HIGH, owasp_category=OwaspCategory.A03_INJECTION,
        target=target, source_module="dast", location="http://localhost:1/a",
        evidence={"tool": "zap", "check_id": "zap-40012", "affected": affected})


def scan(*findings, coverage=SEMGREP, started="2026-01-01T00:00:00+00:00", **kw):
    return ScanRecord(engagement="e", targets=["app"], modules=["sast"], coverage=coverage,
                      started_at=started, results={"app": list(findings)}, **kw)


def counts(base, current):
    return {k: v for k, v in compare(base, current).counts().items() if v}


# ---- fingerprint ---------------------------------------------------------

def test_fingerprint_ignores_line_but_not_code_file_rule_or_target():
    same = fingerprint(sast(line=1))
    assert fingerprint(sast(line=99)) == same
    others = [sast(code="eval(y)"), sast(path="src/b.js"), sast(check="r2"), sast(target="app2")]
    assert len({same, *map(fingerprint, others)}) == 5


def test_fingerprint_without_code_falls_back_to_line():
    a, b = sast(line=1), sast(line=2)
    a.evidence["code_hash"] = b.evidence["code_hash"] = None
    assert fingerprint(a) != fingerprint(b)


def test_sca_fingerprint_same_for_either_tool():
    def f(check, tags):
        return Finding(title=check, severity=Severity.HIGH, target="app", source_module="sca",
                       owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS, tags=tags,
                       evidence={"package": "lodash", "check_id": check})
    assert (fingerprint(f("GHSA-aaaa", ["GHSA-aaaa"]))
            == fingerprint(f("CVE-2020-1", ["CVE-2020-1", "GHSA-aaaa"])))


# ---- comparison ----------------------------------------------------------

def test_moved_line_persists_and_changes_are_told_apart():
    base = scan(sast(line=1), sast(code="gone"))
    assert counts(base, scan(sast(line=50), sast(code="fresh"))) == {"new": 1, "persisting": 1, "fixed": 1}


def test_one_of_two_identical_copies_fixed():
    base = scan(sast(line=1), sast(line=2))
    assert counts(base, scan(sast(line=1))) == {"persisting": 1, "fixed": 1}
    assert counts(scan(sast(line=1)), base) == {"persisting": 1, "new": 1}


@pytest.mark.parametrize("coverage", [
    {}, {"app": {}}, {"app": {"npm-audit": []}}, {"app": {"semgrep": ["p/other"]}}, {"other": SEMGREP["app"]},
])
def test_missing_without_same_coverage_is_not_fixed(coverage):
    assert counts(scan(sast()), scan(coverage=coverage)) == {"not_rechecked": 1}


def test_wider_coverage_still_verifies():
    assert counts(scan(sast()), scan(coverage={"app": {"semgrep": ["p/nodejs", "p/x"]}})) == {"fixed": 1}


def test_finding_of_two_tools_needs_both():
    f = Finding(title="x", severity=Severity.LOW, owasp_category=OwaspCategory.A06_VULNERABLE_COMPONENTS,
                target="app", source_module="sca",
                evidence={"package": "p", "check_id": "G", "tool": "npm-audit+osv-scanner"})
    base = scan(f, coverage={"app": {"npm-audit": [], "osv-scanner": []}})
    assert counts(base, scan(coverage={"app": {"npm-audit": []}})) == {"not_rechecked": 1}
    assert counts(base, scan(coverage=base.coverage)) == {"fixed": 1}


def test_newly_suppressed_is_not_called_fixed():
    fp = sast()
    fp.status = FindingStatus.FALSE_POSITIVE
    assert counts(scan(sast()), scan(fp)) == {"suppressed": 1}
    assert counts(scan(fp), scan(sast())) == {"new": 1}


def test_first_checked_names_tools_missing_from_base():
    diff = compare(scan(coverage={"app": {}}), scan(sast()))
    assert diff.first_checked == ["app: semgrep"]
    assert compare(scan(), scan()).first_checked == []


def test_diagnostics_are_not_compared():
    note = sast()
    note.tags = ["sast", "diagnostic"]
    assert counts(scan(note), scan()) == {}


# ---- coverage as recorded by the orchestrator ----------------------------

class Fake(Module):
    name = "sast"
    supported_types = (TargetType.WEB,)

    def __init__(self, result):
        super().__init__()
        self.result = result

    def coverage(self, target):
        return {"a": ["x"], "b": []}

    def run(self, target, scope):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def note(*tags):
    return Finding(title="n", severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED,
                   target="app", source_module="sast", tags=["diagnostic", *tags])


@pytest.mark.parametrize("result, expected, failed", [
    ([], {"a": ["x"], "b": []}, []),
    ([note("tool:a")], {"b": []}, []),
    ([note()], {}, []),
    (RuntimeError("x"), {}, ["app: SAST"]),
])
def test_orchestrator_coverage(result, expected, failed):
    scope = Scope.from_dict({"authorized": True, "targets": [{"name": "app", "type": "web"}]})
    orch = Orchestrator(scope, [Fake(result)])
    orch.run_target("app")
    assert (orch.coverage, orch.failed) == ({"app": expected}, failed)


def test_aborted_target_has_no_coverage():
    scope = Scope.from_dict({"authorized": True, "targets": [{"name": "app", "type": "web"}]})
    orch = Orchestrator(scope, [Fake([]), Fake(ScopeError("out"))])
    with pytest.raises(ScopeError):
        orch.run_target("app")
    assert orch.coverage == {}


def test_real_modules_report_missing_tools(monkeypatch, tmp_path):
    monkeypatch.setattr("shutil.which", lambda *a, **k: None)
    scope = Scope.from_dict({"authorized": True, "targets": [{
        "name": "app", "type": "web", "hosts": ["localhost"], "urls": ["http://localhost:1"],
        "code_path": str(tmp_path)}]})
    orch = Orchestrator(scope, [SastModule(), ScaModule(), DastModule()])
    orch.run_target("app")
    assert orch.coverage == {"app": {}}

    monkeypatch.setattr("shutil.which", lambda name, *a, **k: name if name == "npm" else None)
    orch.run_target("app")
    assert orch.coverage == {"app": {"npm-audit": []}}


def test_passive_zap_scan_does_not_verify_active_findings():
    scope = Scope.from_dict({"authorized": True, "targets": [{
        "name": "app", "type": "web", "urls": ["http://localhost:1"], "allow_active_scan": True}]})
    target = scope.authorize("app")
    active = {"app": DastModule({"active": True}).coverage(target)}
    passive = {"app": DastModule().coverage(target)}
    f = zap(["GET /a q"])
    assert counts(scan(f, coverage=active), scan(coverage=passive)) == {"not_rechecked": 1}
    assert counts(scan(f, coverage=passive), scan(coverage=active)) == {"fixed": 1}


# ---- storage -------------------------------------------------------------

def test_save_list_load_roundtrip(nexus_data_dir):
    history = ScanHistory()
    record = scan(sast(), sast(code="b", sev=Severity.LOW), id="20260101-000000-aaaaaaaa", error="é ع")
    history.save(record)
    meta, = history.list()
    assert meta["counts"] == {"high": 1, "low": 1} and "results" not in meta
    assert history.load(record.id) == record
    assert (nexus_data_dir / "history").is_dir()


def test_previous_needs_same_targets_done_and_earlier():
    history = ScanHistory()

    def add(n, started, **kw):
        record = scan(started=f"2026-01-0{started}T00:00:00+00:00", id=f"2026010{n}-000000-aaaaaaaa", **kw)
        history.save(record)
        return record

    good = add(1, 1)
    add(2, 2, state="aborted")
    other = add(3, 3)
    other.targets = ["other"]
    history.save(other)
    current = add(4, 4)
    add(5, 5)
    assert history.previous(current) == good.id
    assert history.previous(good) is None


@pytest.mark.parametrize("bad", ["../../etc/passwd", "x", "20260101-000000-aaaaaaaa/..", ""])
def test_ids_cannot_be_paths(bad):
    with pytest.raises(KeyError):
        ScanHistory().load(bad)


def test_damaged_record_is_skipped_and_reported():
    history = ScanHistory()
    path = history.save(scan())
    path.write_text("{broken", encoding="utf-8")
    assert history.list() == []
    with pytest.raises(ValueError):
        history.load(path.stem)


# ---- false-positive marks ------------------------------------------------

def mark(*findings):
    store = SuppressionStore()
    store.add(fingerprint(findings[0]), findings, "constant input")
    return store


def test_mark_applies_to_later_scans_and_can_be_removed():
    store = mark(sast(line=1))
    out = AnalysisLayer(suppressions=store).analyze([sast(line=70), sast(code="other")])
    assert [f.status for f in out] == [FindingStatus.OPEN, FindingStatus.FALSE_POSITIVE]
    assert out[1].evidence["suppressed_reason"] == "constant input"

    store.remove(fingerprint(sast()))
    store.apply(out)
    assert {f.status for f in out} == {FindingStatus.OPEN}
    assert "suppressed_reason" not in out[1].evidence


def test_mark_does_not_hide_more_copies_or_higher_severity():
    store = mark(sast(line=1))
    for worse in ([sast(line=1), sast(line=9)], [sast(sev=Severity.CRITICAL)]):
        store.apply(worse)
        assert all(f.status == FindingStatus.OPEN for f in worse)


def test_mark_does_not_hide_new_urls_of_a_zap_alert():
    store = mark(zap(["GET /a q", "GET /b q"]))
    fewer, more = zap(["GET /a q"]), zap(["GET /a q", "POST /login user"])
    store.apply([fewer])
    store.apply([more])
    assert fewer.status == FindingStatus.FALSE_POSITIVE
    assert more.status == FindingStatus.OPEN


def test_zap_affected_lists_every_instance():
    scope = Scope.from_dict({"authorized": True, "targets": [{
        "name": "app", "type": "web", "hosts": ["localhost"], "urls": ["http://localhost:1"]}]})
    instances = [{"uri": f"http://localhost:1/p{i}?q=secret{i}", "method": "GET", "param": "q"} for i in range(30)]
    f, = parse_zap_json({"site": [{"@name": "http://localhost:1", "alerts": [
        {"pluginid": "1", "alert": "X", "riskcode": "3", "instances": instances}]}]},
        scope.authorize("app"), scope)
    assert len(f.evidence["affected"]) == 30 and "GET /p7 q" in f.evidence["affected"]


def test_damaged_marks_file_shows_everything_and_is_not_overwritten():
    store = mark(sast())
    store.path.write_text("[]", encoding="utf-8")
    f = sast()
    store.apply([f])
    assert f.status == FindingStatus.OPEN
    with pytest.raises(ValueError):
        store.add(fingerprint(f), [f])
    assert store.path.read_text(encoding="utf-8") == "[]"


def test_unknown_fingerprint_cannot_be_marked():
    with pytest.raises(KeyError):
        SuppressionStore().add("nope", [sast()])


def test_record_json_is_plain(nexus_data_dir):
    path = ScanHistory().save(scan(copy.deepcopy(sast())))
    assert len([json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]) == 2
