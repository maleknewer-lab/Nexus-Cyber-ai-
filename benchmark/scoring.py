"""
Benchmark scoring — pure functions, no I/O.

Scores a framework run against the ground-truth OWASP categories:

* **detection rate (recall)** — of the expected categories that the active
  modules *can* detect, how many did the framework surface at least one open
  finding for.
* **missed** — expected, detectable, but not surfaced.
* **suppressed_false_positives** — findings the analysis layer marked as
  false positives (a proxy for noise reduction quality).
* **unexpected_open** — open findings whose OWASP category is not in the
  expected set (informational; category-level, so not strict precision).
* **detected_by** — for each detected category, which modules surfaced it,
  plus a per-module tally, so each phase's contribution is visible
  (e.g. how much DAST and SCA added over SAST alone).

* **precision** — of the findings somebody has judged (``reviewed_findings.yaml``),
  how many are right. Recall alone rewards a scanner that reports everything.

Kept separate from the runner so it is unit-testable without a live target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set

from core.finding import Finding, FindingStatus, Severity
from modules.authz import MANUAL_TEST_TAG


@dataclass
class Precision:
    """Verdicts on the open findings above "info" (those are notes and tests to do by hand)."""

    vulnerability: int = 0
    hardening: int = 0  # right, but advice rather than a weakness
    false_alarm: int = 0
    not_reviewed: List[str] = field(default_factory=list)

    @property
    def reviewed(self) -> int:
        return self.vulnerability + self.hardening + self.false_alarm

    @property
    def rate(self) -> Optional[float]:
        """Share of the reviewed findings that are right; None if none was reviewed."""
        return (self.vulnerability + self.hardening) / self.reviewed if self.reviewed else None

    def as_dict(self) -> Dict:
        return {"vulnerability": self.vulnerability, "hardening": self.hardening, "false_alarm": self.false_alarm,
                "precision": None if self.rate is None else round(self.rate, 3),
                "not_reviewed": self.not_reviewed}


def place_of(finding: Finding, code_path: str) -> str:
    """Where a finding is, the same on every computer: the route, or ``file:line`` below ``code_path``."""
    if finding.evidence.get("route"):
        return finding.evidence["route"]
    place, root = (finding.location or "").replace("\\", "/"), code_path.replace("\\", "/").rstrip("/") + "/"
    return place.split(root, 1)[-1]


def precision(findings: Sequence[Finding], reviewed: Dict, code_path: str) -> Precision:
    verdicts = {(r["check"], r["place"]): r["verdict"] for r in reviewed.get("findings", [])}
    out = Precision()
    for f in findings:
        if f.status == FindingStatus.FALSE_POSITIVE or f.severity == Severity.INFO:
            continue
        key = (f.evidence.get("check_id") or f.title, place_of(f, code_path))
        verdict = verdicts.get(key)
        if verdict is None:
            out.not_reviewed.append(" ".join(key))
        else:
            setattr(out, verdict, getattr(out, verdict) + 1)
    return out


def format_precision(p: Precision) -> str:
    if p.rate is None:
        return "Precision             : not known, no finding was reviewed"
    return (f"Precision             : {p.rate:.0%} ({p.vulnerability + p.hardening}/{p.reviewed} reviewed findings are right: "
            f"{p.vulnerability} weaknesses, {p.hardening} hardening advice; {p.false_alarm} false alarms)\n"
            f"Not reviewed          : {len(p.not_reviewed)}")


@dataclass
class BenchmarkResult:
    active_modules: List[str]
    expected_total: int
    expected_detectable: int
    detected: List[str] = field(default_factory=list)
    missed: List[str] = field(default_factory=list)
    unexpected_open: List[str] = field(default_factory=list)
    total_open: int = 0
    suppressed_false_positives: int = 0
    #: category -> sorted module names that surfaced it (detected categories only)
    detected_by: Dict[str, List[str]] = field(default_factory=dict)
    #: module -> number of open findings it produced
    open_by_module: Dict[str, int] = field(default_factory=dict)

    @property
    def detection_rate(self) -> float:
        if self.expected_detectable == 0:
            return 0.0
        return len(self.detected) / self.expected_detectable

    def as_dict(self) -> Dict:
        return {
            "active_modules": self.active_modules,
            "expected_total": self.expected_total,
            "expected_detectable": self.expected_detectable,
            "detected": sorted(self.detected),
            "missed": sorted(self.missed),
            "unexpected_open_categories": sorted(self.unexpected_open),
            "total_open_findings": self.total_open,
            "suppressed_false_positives": self.suppressed_false_positives,
            "detection_rate": round(self.detection_rate, 3),
            "detected_by": {k: self.detected_by[k] for k in sorted(self.detected_by)},
            "open_by_module": dict(sorted(self.open_by_module.items())),
        }


def _detectable_categories(ground_truth: Dict, active_modules: Sequence[str]) -> Set[str]:
    active = set(active_modules)
    out = set()
    for entry in ground_truth.get("owasp_expected", []):
        if active & set(entry.get("detectable_by", [])):
            out.add(entry["id"])
    return out


def score(
    findings: Sequence[Finding],
    ground_truth: Dict,
    active_modules: Sequence[str],
) -> BenchmarkResult:
    """Score a list of findings for one target against the ground truth."""
    expected_all = {e["id"] for e in ground_truth.get("owasp_expected", [])}
    expected_detectable = _detectable_categories(ground_truth, active_modules)

    # A test to do by hand has not detected anything.
    findings = [f for f in findings if MANUAL_TEST_TAG not in f.tags]
    open_findings = [f for f in findings if f.status != FindingStatus.FALSE_POSITIVE]
    suppressed = sum(1 for f in findings if f.status == FindingStatus.FALSE_POSITIVE)

    open_categories = {f.owasp_category.value for f in open_findings}

    detected = sorted(expected_detectable & open_categories)
    missed = sorted(expected_detectable - open_categories)
    unexpected = sorted(open_categories - expected_all)

    detected_by: Dict[str, Set[str]] = {c: set() for c in detected}
    open_by_module: Dict[str, int] = {}
    for f in open_findings:
        open_by_module[f.source_module] = open_by_module.get(f.source_module, 0) + 1
        if f.owasp_category.value in detected_by:
            detected_by[f.owasp_category.value].add(f.source_module)

    return BenchmarkResult(
        active_modules=list(active_modules),
        expected_total=len(expected_all),
        expected_detectable=len(expected_detectable),
        detected=detected,
        missed=missed,
        unexpected_open=unexpected,
        total_open=len(open_findings),
        suppressed_false_positives=suppressed,
        detected_by={k: sorted(v) for k, v in detected_by.items()},
        open_by_module=open_by_module,
    )


def format_report(result: BenchmarkResult) -> str:
    lines = [
        "=" * 60,
        "NEXUS BENCHMARK — Juice Shop",
        "=" * 60,
        f"Active modules        : {', '.join(result.active_modules)}",
        f"Expected categories   : {result.expected_total} total, "
        f"{result.expected_detectable} detectable by active modules",
        f"Detection rate        : {result.detection_rate:.0%} "
        f"({len(result.detected)}/{result.expected_detectable})",
        f"Open findings         : {result.total_open}",
        f"Suppressed (FP)       : {result.suppressed_false_positives}",
        "",
        "Detected categories:",
    ]
    lines += [
        f"  + {c}" + (f"  [{', '.join(result.detected_by.get(c, []))}]" if result.detected_by.get(c) else "")
        for c in result.detected
    ] or ["  (none)"]
    lines += ["", "Missed (detectable but not surfaced):"]
    lines += [f"  - {c}" for c in result.missed] or ["  (none)"]
    if result.open_by_module:
        lines += ["", "Open findings by module:"]
        lines += [f"  {m:<6}: {n}" for m, n in sorted(result.open_by_module.items())]
    if result.unexpected_open:
        lines += ["", "Open findings outside the expected set (review):"]
        lines += [f"  ? {c}" for c in result.unexpected_open]
    lines.append("=" * 60)
    return "\n".join(lines)
