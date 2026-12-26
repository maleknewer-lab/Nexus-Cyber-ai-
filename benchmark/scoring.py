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

* **recall per weakness**: of the weaknesses known to be in the code
  (``known_weaknesses.yaml``), how many a finding points at, at the right place and for
  the right reason. The detection rate above needs one finding for a whole category.
* **lost**: right findings of an earlier run that are gone. A change that removes false
  alarms must not remove these.

Kept separate from the runner so it is unit-testable without a live target.
"""

from __future__ import annotations

import re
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
    lost: List[str] = field(default_factory=list)  # right, and no longer reported
    by_check: Dict[str, List[int]] = field(default_factory=dict)  # check -> [right, false alarms]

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
                "not_reviewed": self.not_reviewed, "lost": self.lost, "by_check": self.by_check}


def place_of(finding: Finding, code_path: str) -> str:
    """Where a finding is, the same on every computer: the route, or ``file:line`` below ``code_path``."""
    if finding.evidence.get("route"):
        return finding.evidence["route"]
    place, root = (finding.location or "").replace("\\", "/"), code_path.replace("\\", "/").rstrip("/") + "/"
    return place.split(root, 1)[-1]


def _checks_of(f: Finding) -> List[str]:
    """The rule of a finding, and those of the findings merged into it."""
    return [f.evidence.get("check_id") or f.title, *f.evidence.get("also_reported_by", [])]


def _counts(f: Finding) -> bool:
    return f.status != FindingStatus.FALSE_POSITIVE and f.severity != Severity.INFO


def precision(findings: Sequence[Finding], reviewed: Dict, code_path: str) -> Precision:
    verdicts = {(r["check"], r["place"]): r["verdict"] for r in reviewed.get("findings", [])}
    out = Precision()
    for f in findings:
        if not _counts(f):
            continue
        place = place_of(f, code_path)
        checks = _checks_of(f)
        # A merged finding is right if one of the rules in it is.
        found = {verdicts[c, place] for c in checks if (c, place) in verdicts}
        verdict = next((v for v in ("vulnerability", "hardening", "false_alarm") if v in found), None)
        if verdict is None:
            out.not_reviewed.append(f"{checks[0]} {place}")
        else:
            setattr(out, verdict, getattr(out, verdict) + 1)
            out.by_check.setdefault(checks[0], [0, 0])[verdict == "false_alarm"] += 1
    return out


def lost(findings: Sequence[Finding], reviewed: Dict, code_path: str) -> List[str]:
    """
    Reviewed findings that are right and that this run does not report.

    Only rules of this project: those of the registry need semgrep.dev.
    """
    reported = {(c, place_of(f, code_path)) for f in findings if _counts(f) for c in _checks_of(f)}
    return [f"{r['check']} {r['place']}" for r in reviewed.get("findings", [])
            if r["verdict"] != "false_alarm" and re.match(r"nexus-|authz-|finance-", r["check"])
            and (r["check"], r["place"]) not in reported]


@dataclass
class Recall:
    """Known weaknesses that a finding points at."""

    found: Dict[str, str] = field(default_factory=dict)  # weakness -> the finding
    missed: List[str] = field(default_factory=list)
    out_of_reach: List[str] = field(default_factory=list)  # among the missed: cannot be seen in the source

    @property
    def total(self) -> int:
        return len(self.found) + len(self.missed)

    @property
    def rate(self) -> Optional[float]:
        return len(self.found) / self.total if self.total else None

    def as_dict(self) -> Dict:
        return {"found": self.found, "missed": self.missed, "out_of_reach": self.out_of_reach, "total": self.total,
                "recall": None if self.rate is None else round(self.rate, 3)}


def _covers(place: str, found_at: str) -> bool:
    """``found_at`` lies in ``place``: "file:3", "file:3-9", or a route."""
    lines = re.fullmatch(r"(.+):(\d+)(?:-(\d+))?", place)
    at = re.fullmatch(r"(.+):(\d+)", found_at)
    if not lines or not at or " " in place:
        return place == found_at
    return lines[1] == at[1] and int(lines[2]) <= int(at[2]) <= int(lines[3] or lines[2])


def recall(findings: Sequence[Finding], weaknesses: Sequence[Dict], code_path: str) -> Recall:
    places = [(place_of(f, code_path), {int(n) for t in f.tags for n in re.findall(r"CWE-(\d+)", t)}, _checks_of(f)[0])
              for f in findings if _counts(f)]
    out = Recall()
    for w in weaknesses:
        hit = next((f"{check} {at}" for at, cwe, check in places
                    if cwe & set(w["cwe"]) and any(_covers(p, at) for p in w["places"])), None)
        if hit:
            out.found[w["id"]] = hit
            continue
        out.missed.append(w["id"])
        if w.get("out_of_reach"):
            out.out_of_reach.append(w["id"])
    return out


def format_recall(name: str, r: Recall) -> str:
    if not r.total:
        return f"Recall, {name:<14}: none known"
    reachable = r.total - len(r.out_of_reach)
    text = f"Recall, {name:<14}: {r.rate:.0%} ({len(r.found)}/{r.total} known weaknesses found"
    if r.out_of_reach:
        text += f"; {len(r.found)}/{reachable} of those the source can show"
    missed = [m for m in r.missed if m not in r.out_of_reach]
    return text + ")" + (f"\n  missed: {', '.join(missed)}" if missed else "")


def verification_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    """Count findings by active-verification outcome (see :mod:`poc.verifier`)."""
    counts = {"confirmed": 0, "rejected": 0, "unverifiable": 0, "not_run": 0}
    for f in findings:
        counts[f.verification.value] = counts.get(f.verification.value, 0) + 1
    return counts


def format_verification(counts: Dict[str, int]) -> str:
    judged = counts["confirmed"] + counts["rejected"] + counts["unverifiable"]
    if not judged:
        return "Verification          : no PoC was run (static-only or no local target)"
    return (f"Verification          : {counts['confirmed']} confirmed, "
            f"{counts['rejected']} rejected (auto-suppressed), "
            f"{counts['unverifiable']} unverifiable, by running PoCs on the local copy")


def format_precision(p: Precision) -> str:
    if p.rate is None:
        return "Precision             : not known, no finding was reviewed"
    return (f"Precision             : {p.rate:.0%} ({p.vulnerability + p.hardening}/{p.reviewed} reviewed findings are right: "
            f"{p.vulnerability} weaknesses, {p.hardening} hardening advice; {p.false_alarm} false alarms)\n"
            f"Not reviewed          : {len(p.not_reviewed)}"
            + "".join(f"\n  ? {n}" for n in p.not_reviewed[:20])
            + (f"\nRight, but gone       : {len(p.lost)}" + "".join(f"\n  ! {n}" for n in p.lost) if p.lost else ""))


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
