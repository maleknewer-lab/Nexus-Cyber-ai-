"""Vulnerable packages as one entry each, in the report and on the console."""

import re

from core.finding import FindingStatus, Severity
from core.history import ScanRecord
from core.scope import Scope
from core.suppressions import SuppressionStore
from modules.sca import ScaModule, parse_npm_audit_json
from reporting import html_report, reporter
from reporting.packages import by_package
from reporting.scan_view import build_view


def advisory(name, number, severity="high"):
    return {"source": number, "name": name, "title": f"{name} bug {number}", "severity": severity,
            "url": f"https://github.com/advisories/GHSA-{number}", "range": "*"}


AUDIT = {"vulnerabilities": {
    "tar": {"name": "tar", "isDirect": False, "effects": ["builder"], "via": [advisory("tar", n) for n in range(1, 6)],
            "fixAvailable": {"name": "sqlite", "version": "9.0.0", "isSemVerMajor": True}},
    "builder": {"name": "builder", "isDirect": False, "effects": ["sqlite"], "via": ["tar"]},
    "sqlite": {"name": "sqlite", "isDirect": True, "effects": [], "via": ["builder"]},
    "express": {"name": "express", "isDirect": True, "effects": [], "via": [advisory("express", 10)], "fixAvailable": True},
    "left-over": {"name": "left-over", "isDirect": True, "effects": [], "via": [advisory("left-over", 11)]},
    "tester": {"name": "tester", "isDirect": True, "effects": [], "via": [advisory("tester", 12, "critical")], "dev": True},
}}


def scan(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "app.js").write_text("const express = require('express')\n", encoding="utf-8")
    monkeypatch.setattr("modules.sca.shutil.which", lambda name: name)
    module = ScaModule({"tools": ["npm-audit"]})
    monkeypatch.setattr(module, "_run_npm_audit", lambda folder: AUDIT)
    scope = Scope.from_dict({"authorized": True, "targets": [{"name": "shop", "type": "web", "code_path": str(tmp_path)}]})
    return module.run(scope.authorize("shop"), scope)


def test_one_entry_per_package_and_what_to_upgrade_first(tmp_path, monkeypatch):
    packages = by_package(scan(tmp_path, monkeypatch))
    # Development last whatever its severity; unused packages behind those the code loads.
    assert [(p.name, len(p.findings)) for p in packages] == [("express", 1), ("left-over", 1), ("tar", 5), ("tester", 1)]
    express, unused, tar, tester = packages
    assert tar.comes_with == ["sqlite"] and tar.fixes == ["Upgrade to sqlite@9.0.0 (semver-major)"]
    assert express.direct and not express.not_imported and unused.not_imported and tester.dev


def test_no_advisory_is_lost_in_the_report(tmp_path, monkeypatch):
    findings = scan(tmp_path, monkeypatch)
    record = ScanRecord(engagement="e", targets=["shop"], modules=["sca"], results={"shop": findings})
    page = html_report.render(build_view(record, None, SuppressionStore()))
    assert all(f"bug {n}<" in page for n in (1, 2, 3, 4, 5, 10, 11, 12))
    assert "8 ثغرة معروفة ضمن 4 مكتبة" in page
    assert '<strong class="sev-high">0</strong>' in page  # the big numbers are those of the application
    assert re.search(r"تأتي مع <span class=\"ltr\">sqlite</span>", page)


def test_suppressed_advisories_leave_the_entry(tmp_path, monkeypatch):
    findings = scan(tmp_path, monkeypatch)
    for f in findings:
        if f.evidence["package"] == "tar":
            f.status = FindingStatus.FALSE_POSITIVE
    record = ScanRecord(engagement="e", targets=["shop"], modules=["sca"], results={"shop": findings})
    assert "3 ثغرة معروفة ضمن 3 مكتبة" in html_report.render(build_view(record, None, SuppressionStore()))


def test_console_summary_has_one_line_per_package(tmp_path, monkeypatch):
    text = reporter.summary({"shop": scan(tmp_path, monkeypatch)})
    assert "Vulnerable packages: 4, with 8 known vulnerabilities" in text
    assert "[high] tar, 5 known, comes with sqlite: Upgrade to sqlite@9.0.0 (semver-major)" in text


def test_circles_between_packages_end():
    data = {"vulnerabilities": {"a": {"effects": ["b"], "via": [advisory("a", 1)]}, "b": {"effects": ["a"], "via": ["a"]}}}
    target = Scope.from_dict({"authorized": True, "targets": [{"name": "s", "type": "web"}]}).targets["s"]
    finding, = parse_npm_audit_json(data, target)
    assert finding.evidence["comes_with"] == [] and finding.severity == Severity.HIGH
