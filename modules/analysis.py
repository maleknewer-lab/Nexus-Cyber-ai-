"""
Analysis layer — initial findings post-processing.

Scanner modules (Recon, SAST, DAST, SCA) emit raw findings. This layer
takes the aggregated list for a target and:

1. **De-duplicates** findings that describe the same issue at the same place
   (merging their evidence, tags and references, keeping the highest severity).
   Two semgrep rules that see the same weakness on the same line are one finding too.
2. **Suppresses known false positives** — results in vendored / generated /
   test paths, and any rule ids the user explicitly suppresses — by marking them
   ``FALSE_POSITIVE`` (kept for auditability, not silently dropped). Findings
   the user marked as false positive in an earlier scan are treated the same
   way (see :mod:`core.suppressions`).
   Code samples that no program runs count as false positives as well, and a file name
   that was checked before its use is noted, not reported (:mod:`modules.code_context`).
3. **Classifies** — assigns a rough CVSS base score from severity when a module
   did not provide one, and leaves OWASP categories as set by the module.

It is deliberately conservative: it never deletes a finding, and one that it merges
into another is named there, so no real issue is hidden.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import knowledge_base
from core.finding import Finding, FindingStatus, Severity
from core.suppressions import SuppressionStore
from modules.code_context import CodeContext

log = logging.getLogger("nexus.analysis")

# Path fragments that indicate non-first-party or generated code.
_DEFAULT_SUPPRESS_PATHS = (
    "node_modules/", "/vendor/", "vendor/", "dist/", "build/",
    ".min.js", "__tests__/", "/test/", "/tests/", ".test.", ".spec.",
)

# Registry rules that one of the bundled rules replaces: it knows the harmless cases, so
# what only the registry rule reports is one of those.
_REFINED = {"express-check-directory-listing": "nexus-directory-listing"}
_BUNDLED_PREFIX = "nexus-"
#: Rule -> (question to CodeContext, why the finding is wrong when the answer is yes).
_HARMLESS = {
    "nexus-client-controlled-role": ("decides_nothing", "the comparison is only recorded; the request goes on either way"),
    "nexus-jwt-decoded-not-verified": ("only_times_read", "only the times in the token are read, not who the user is"),
    "nexus-eval-variable": ("made_here", "the text is put together from the program's own numbers and texts"),
}
_REACT_HTML = {"nexus-xss-react-html", "react-dangerouslysetinnerhtml"}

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
        self._contexts: Dict[Path, CodeContext] = {}

    # ---- public API ---------------------------------------------------

    def analyze(self, findings: Sequence[Finding]) -> List[Finding]:
        self._contexts.clear()  # the code may have changed since the last scan
        deduped = self._merge_same_weakness(self._dedupe(findings))
        processed = [self._classify(self._look_around(self._suppress(f))) for f in deduped]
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

    def _merge_same_weakness(self, findings: Sequence[Finding]) -> List[Finding]:
        """One semgrep finding per line and kind of weakness, whichever rules see it."""
        groups: Dict[Tuple, List[Finding]] = {}
        for f in findings:
            entry = knowledge_base.lookup(f) if f.source_module == "sast" and f.location else None
            # The general entry of a category says nothing about the kind.
            kind = entry.id if entry and entry.owasp is None else id(f)
            groups.setdefault((f.target, f.location, kind), []).append(f)
        out = []
        for group in groups.values():
            # The bundled rule explains it better; otherwise the more severe one.
            group.sort(key=lambda f: (not _check(f).startswith(_BUNDLED_PREFIX), -f.severity.rank))
            keep, others = group[0], group[1:]
            if others:
                keep.severity = max((f.severity for f in group), key=lambda s: s.rank)
                keep.tags = [*keep.tags, *sorted({t for f in others for t in f.tags} - set(keep.tags) - {_check(f) for f in others})]
                keep.references = sorted({r for f in group for r in f.references})
                keep.evidence["also_reported_by"] = [_check(f) for f in others]
            out.append(keep)
        return out

    def _look_around(self, f: Finding) -> Finding:
        """What the rest of the project says about a semgrep finding."""
        if f.source_module != "sast" or f.status == FindingStatus.FALSE_POSITIVE or not f.evidence.get("path"):
            return f
        place, _, line = (f.location or "").rpartition(":")
        context = self._context(place, f.evidence["path"])
        if context is None or not line.isdigit():
            return f
        reason = context.sample_reason(f.evidence["path"])
        short = _check(f).rsplit(".", 1)[-1]
        if not reason and short in _REFINED and "/.well-known" in str(f.evidence.get("code")):
            reason = f"known harmless case of {_REFINED[short]}"
        if not reason and short == "nexus-unsafe-deserialization" and re.search(
                r"\b(?:yaml|jsyaml)\.load\(", str(f.evidence.get("code"))):
            if (context.major_version(f.evidence["path"], "js-yaml") or 0) >= 4:
                reason = "js-yaml 4 and later load plain data only"
        if not reason and short in _REACT_HTML and context.html_fixed(f.evidence["path"], int(line)):
            reason = "the inserted HTML is fixed text, or only values that a strict pattern or type allows"
        if not reason and context.generated(f.evidence["path"]):
            reason = "file written by a bundler; look at the source or the package instead"
        judge = _HARMLESS.get(short)
        if not reason and judge and getattr(context, judge[0])(f.evidence["path"], int(line)):
            reason = judge[1]
        if reason:
            f.status = FindingStatus.FALSE_POSITIVE
            f.evidence["suppressed_reason"] = reason
            return f
        if re.search(r"CWE-(?:22|73)\b", " ".join(f.tags)) and context.slash_refused(f.evidence["path"], int(line)):
            # Not a false positive for certain: "\\" leaves the folder on a Windows server.
            f.severity = Severity.INFO
            f.evidence["checked_before"] = "names with '/' are refused; on a Windows server refuse '\\' as well"
        if short == "nexus-weak-hash":
            if context.hash_use(f.evidence["path"], int(line)):
                f.severity = Severity.INFO
                f.evidence["purpose"] = "names or compares content, protects nothing"
            elif re.search(r"\bcreateHmac\b", str(f.evidence.get("code"))):
                # No forgery is known for HMAC with these; often the protocol of a service asks for it.
                f.severity = min(f.severity, Severity.LOW, key=lambda s: s.rank)
        return f

    def _context(self, place: str, rel: str) -> Optional[CodeContext]:
        """The project of a file, from its full path and its path in the project."""
        full = place.replace("\\", "/")
        if not full.endswith("/" + rel):
            return None
        root = Path(full[: -len(rel)])
        if root not in self._contexts:
            self._contexts[root] = CodeContext(root)
        return self._contexts[root]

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


def _check(f: Finding) -> str:
    return str(f.evidence.get("check_id") or "")


def analyze_results(
    results: Dict[str, List[Finding]],
    layer: AnalysisLayer | None = None,
) -> Dict[str, List[Finding]]:
    """Apply an AnalysisLayer to a ``{target: [findings]}`` mapping."""
    layer = layer or AnalysisLayer()
    return {target: layer.analyze(findings) for target, findings in results.items()}
