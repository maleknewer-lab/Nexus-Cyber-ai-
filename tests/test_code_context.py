"""What the project around a semgrep finding says about it."""

import pytest

from core.finding import Finding, FindingStatus, OwaspCategory, Severity
from modules.analysis import AnalysisLayer
from modules.code_context import CodeContext

SAMPLE = "app.use('/ftp', serveIndex('ftp'))\napp.use(cookieParser('kekse'))\n"
FILES = {
    "package.json": '{"main": "server.js", "dependencies": {"js-yaml": "^4.1.0"}}',
    "server.js": "const app = require('express')();\nrequire('./jobs/clean');\n",
    "samples/one.ts": SAMPLE,
    "samples/two.ts": "router.get('/x', show)\n",
    "samples/three.ts": "db.users.find({})\n",
    "samples/four.ts": "export const allowed = (url) => list.includes(url)\nconst list = ['a']\n",
    "samples/list.json": '["one.ts", "two.ts"]',
}


@pytest.fixture
def project(tmp_path):
    def make(files):
        for name, text in files.items():
            path = tmp_path / "shop" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return tmp_path / "shop"
    return make


def finding(root, place, check="nexus-sql-injection", cwe=89, code="", severity=Severity.HIGH):
    return Finding(title=check, severity=severity, owasp_category=OwaspCategory.A03_INJECTION, target="shop",
                   source_module="sast", location=f"{root}/{place}", tags=[check, f"CWE-{cwe}"],
                   evidence={"check_id": check, "path": place.rsplit(":", 1)[0], "code": code})


def test_files_no_program_runs_are_samples(project):
    context = CodeContext(project(FILES))
    assert "never defines app" in context.sample_reason("samples/one.ts")
    # Complete code, but in a folder of samples.
    assert "next to it" in context.sample_reason("samples/four.ts")
    assert context.sample_reason("server.js") is None


@pytest.mark.parametrize("name, text, more", [
    # Loaded by name, also from a page or a setting.
    ("lib/part.js", SAMPLE, {"index.html": '<script src="/lib/part.js"></script>'}),
    ("lib/part.js", SAMPLE, {"tsconfig.json": '{"files": ["lib/part.js"]}'}),
    # Another plain script defines the name for all of them.
    ("lib/part.js", "shop.start(1)\n", {"lib/first.js": "var shop = {}\n"}),
    ("lib/part.js", "shop.start(1)\n", {"lib/first.js": "global.shop = require('x')\n"}),
    # A script of a page, bundled by pattern.
    ("js/part.js", "imagesLoaded(window.document, () => {})\n", {}),
    # Picked up from its folder by the program; it defines everything it uses.
    ("models/user.js", "module.exports = (sequelize, types) => sequelize.define('user', {})\n", {}),
    ("lib/part.js", "class A { run (x) { return x.y } }\nfunction go (a) { return a.b(new A()) }\n", {}),
])
def test_doubt_keeps_a_file(project, name, text, more):
    assert CodeContext(project({name: text, **more})).sample_reason(name) is None


def test_samples_become_false_positives_with_a_reason(project):
    root = project(FILES)
    sample, real = AnalysisLayer().analyze([finding(root, "server.js:1"), finding(root, "samples/one.ts:1")])[::-1]
    assert sample.status == FindingStatus.FALSE_POSITIVE and "code sample" in sample.evidence["suppressed_reason"]
    assert real.status == FindingStatus.OPEN


GUARDED = """const serve = ({ params }, res) => {
  const file = params.file
  if (!file.includes('/')) {
    res.sendFile(path.resolve('keys/', file))
  }
  res.sendFile(path.resolve('keys/', file))
}
"""


def test_a_checked_file_name_is_noted_not_reported(project):
    root = project({"serve.js": GUARDED, "other.js": GUARDED.replace("  if", "  let a\n  if").replace(
        "    res", "    file = undo(file)\n    res", 1)})
    rule = "javascript.express.express-res-sendfile"
    out = {f.location.rsplit("/", 1)[1]: f for f in AnalysisLayer().analyze(
        [finding(root, place, rule, 73) for place in ("serve.js:4", "serve.js:6", "other.js:6")])}
    assert out["serve.js:4"].severity == Severity.INFO and "Windows" in out["serve.js:4"].evidence["checked_before"]
    assert out["serve.js:6"].severity == out["other.js:6"].severity == Severity.HIGH


@pytest.mark.parametrize("version, harmless", [
    ("^4.1.0", True), ("5.0.1", True), ("^3.14.0", False), (">=3.0.0", False), (">=3 <5", False), ("latest", False)])
def test_yaml_load_depends_on_the_version(project, version, harmless):
    root = project({"package.json": '{"dependencies": {"js-yaml": "%s"}}' % version, "a/b.js": "const yaml = require('js-yaml')\nyaml.load(x)\n"})
    f = finding(root, "a/b.js:2", "nexus-unsafe-deserialization", 502, "yaml.load(x)")
    assert (AnalysisLayer().analyze([f])[0].status == FindingStatus.FALSE_POSITIVE) is harmless


def test_two_rules_for_one_weakness_are_one_finding(project):
    root = project({"a.js": "x\n"})
    registry = finding(root, "a.js:1", "javascript.sequelize.express-sequelize-injection", 89, severity=Severity.CRITICAL)
    own, other = finding(root, "a.js:1"), finding(root, "a.js:1", "nexus-weak-hash", 328)
    out = AnalysisLayer().analyze([registry, own, other])
    assert len(out) == 2
    merged = next(f for f in out if f.evidence["check_id"] == "nexus-sql-injection")
    assert merged.evidence["also_reported_by"] == ["javascript.sequelize.express-sequelize-injection"]
    assert merged.severity == Severity.CRITICAL


def test_listing_of_well_known_is_harmless(project):
    root = project({"a.js": "x\n"})
    rule = "javascript.express.express-check-directory-listing"
    out = AnalysisLayer().analyze([finding(root, "a.js:1", rule, 548, "app.use('/.well-known', serveIndex('w'))"),
                                   finding(root, "a.js:2", rule, 548, "app.use('/ftp', serveIndex('ftp'))")])
    assert [f.status for f in out] == [FindingStatus.OPEN, FindingStatus.FALSE_POSITIVE]
