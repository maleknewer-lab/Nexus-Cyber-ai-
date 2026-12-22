"""
Analysis layer — initial findings post-processing.

Scanner modules (Recon, SAST, DAST, SCA) emit raw findings. This layer
takes the aggregated list for a target and:

1. **De-duplicates** findings that describe the same issue at the same place
   (merging their evidence, tags and references, keeping the highest severity).
2. **Suppresses known false positives** — results in vendored / generated /
   test paths, and any rule ids the user explicitly suppresses — by marking them
   ``FALSE_POSITIVE`` (kept for auditability, not silently dropped). Findings
   the user marked as false positive in an earlier scan are treated the same
   way (see :mod:`core.suppressions`).
3. **Classifies** — assigns a rough CVSS base score from severity when a module
   did not provide one, and leaves OWASP categories as set by the module.

It is deliberately conservative: it never *raises* severity and never deletes a
finding, so no real issue is hidden.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Sequence, Tuple

from core.finding import Finding, FindingStatus, Severity
from core.suppressions import SuppressionStore

log = logging.getLogger("nexus.analysis")

# Path fragments that indicate non-first-party or generated code.
_DEFAULT_SUPPRESS_PATHS = (
    "node_modules/", "/vendor/", "vendor/", "dist/", "build/",
    ".min.js", "__tests__/", "/test/", "/tests/", ".test.", ".spec.",
)

# Rough CVSS 3.1 base-score anchors per qualitative severity (approximate).
_CVSS_BY_SEVERITY = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 3.1,
    Severity.INFO: 0.0,
}


class AnalysisLayer:
    def __init__(
        self,
        suppress_paths: Sequence[str] | None = None,
        suppress_rules: Sequence[str] | None = None,
        suppressions: SuppressionStore | None = None,
    ) -> None:
        self.suppressions = suppressions
        self.suppress_paths = tuple(suppress_paths) if suppress_paths is not None else _DEFAULT_SUPPRESS_PATHS
        self.suppress_rules = set(suppress_rules or ())

    # ---- public API ---------------------------------------------------

    def analyze(self, findings: Sequence[Finding]) -> List[Finding]:
        deduped = self._dedupe(findings)
        processed = [self._classify(self._suppress(f)) for f in deduped]
        if self.suppressions is not None:
            self.suppressions.apply(processed)
        # Highest severity first; suppressed ones sink to the bottom.
        processed.sort(
            key=lambda f: (
                f.status != FindingStatus.FALSE_POSITIVE,
                f.severity.rank,
            ),
            reverse=True,
        )
        return processed

    # ---- steps --------------------------------------------------------

    def _dedupe_key(self, f: Finding) -> Tuple:
        return (f.target, f.owasp_category.value, f.title, f.location)

    def _dedupe(self, findings: Sequence[Finding]) -> List[Finding]:
        merged: Dict[Tuple, Finding] = {}
        for f in findings:
            key = self._dedupe_key(f)
            existing = merged.get(key)
            if existing is None:
                merged[key] = f
                continue
            # Keep the higher-severity record, merge tags/references.
            keep, drop = (f, existing) if f.severity.rank > existing.severity.rank else (existing, f)
            keep.tags = sorted(set(keep.tags) | set(drop.tags))
            keep.references = sorted(set(keep.references) | set(drop.references))
            keep.evidence.setdefault("duplicates_merged", 0)
            keep.evidence["duplicates_merged"] += 1
            merged[key] = keep
        return list(merged.values())

    def _suppress(self, f: Finding) -> Finding:
        rule_ids = set(f.tags) | {str(f.evidence.get("check_id", ""))}
        if rule_ids & self.suppress_rules:
            f.status = FindingStatus.FALSE_POSITIVE
            f.evidence["suppressed_reason"] = "rule in suppress list"
            return f
        # SAST gives the path inside the project; the folders above it (say
        # C:/build/shop) tell nothing about the code.
        loc = str(f.evidence.get("path") or f.location or "").replace("\\", "/")
        if loc.lower().startswith(("http://", "https://")):
            # DAST findings are URLs, not source paths: a route like /build/ or
            # /test/ on a live app is first-party and must not be suppressed.
            return f
        for frag in self.suppress_paths:
            if frag in loc:
                f.status = FindingStatus.FALSE_POSITIVE
                f.evidence["suppressed_reason"] = f"non-first-party path ({frag})"
                return f
        return f

    def _classify(self, f: Finding) -> Finding:
        if f.cvss_score is None:
            f.cvss_score = _CVSS_BY_SEVERITY.get(f.severity, 0.0)
        return f


def analyze_results(
    results: Dict[str, List[Finding]],
    layer: AnalysisLayer | None = None,
) -> Dict[str, List[Finding]]:
    """Apply an AnalysisLayer to a ``{target: [findings]}`` mapping."""
    layer = layer or AnalysisLayer()
    return {target: layer.analyze(findings) for target, findings in results.items()}
