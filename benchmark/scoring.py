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

Kept separate from the runner so it is unit-testable without a live target.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Set

from core.finding import Finding, FindingStatus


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

    open_findings = [f for f in findings if f.status != FindingStatus.FALSE_POSITIVE]
    suppressed = sum(1 for f in findings if f.status == FindingStatus.FALSE_POSITIVE)

    open_categories = {f.owasp_category.value for f in open_findings}

    detected = sorted(expected_detectable & open_categories)
    missed = sorted(expected_detectable - open_categories)
    unexpected = sorted(open_categories - expected_all)

    return BenchmarkResult(
        active_modules=list(active_modules),
        expected_total=len(expected_all),
        expected_detectable=len(expected_detectable),
        detected=detected,
        missed=missed,
        unexpected_open=unexpected,
        total_open=len(open_findings),
        suppressed_false_positives=suppressed,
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
    lines += [f"  + {c}" for c in result.detected] or ["  (none)"]
    lines += ["", "Missed (detectable but not surfaced):"]
    lines += [f"  - {c}" for c in result.missed] or ["  (none)"]
    if result.unexpected_open:
        lines += ["", "Open findings outside the expected set (review):"]
        lines += [f"  ? {c}" for c in result.unexpected_open]
    lines.append("=" * 60)
    return "\n".join(lines)
