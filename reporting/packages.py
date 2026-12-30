"""
Vulnerable packages, one entry per package instead of one per advisory.

An old package easily has ten advisories and one remedy: a newer version. Listed one by
one they bury everything else in a report. Nothing is left out here: every advisory is
in the entry of its package.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple

from core.finding import Finding, Severity
from modules.sca import DEV_TAG


def is_package(f: Finding) -> bool:
    return f.source_module == "sca" and bool(f.evidence.get("package"))


@dataclass
class Package:
    target: str
    name: str
    findings: List[Finding]  # worst first

    @property
    def severity(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def counts(self) -> Dict[Severity, int]:
        return Counter(f.severity for f in self.findings)

    @property
    def dev(self) -> bool:
        """Every way it gets into the project is for development only."""
        return all(DEV_TAG in f.tags for f in self.findings)

    @property
    def direct(self) -> bool:
        return any(f.evidence.get("direct") for f in self.findings)

    @property
    def not_imported(self) -> bool:
        """Listed in package.json, and no source file loads it by name."""
        return self.direct and all(f.evidence.get("imported") is False for f in self.findings if f.evidence.get("direct"))

    def _all(self, key: str) -> List[str]:
        out: List[str] = []
        for f in self.findings:
            value = f.evidence.get(key)
            out += value if isinstance(value, list) else [value] if value else []
        return list(dict.fromkeys(map(str, out)))

    @property
    def comes_with(self) -> List[str]:
        return [] if self.direct else self._all("comes_with")

    @property
    def manifests(self) -> List[str]:
        return self._all("manifest")

    @property
    def fixes(self) -> List[str]:
        return self._all("fix")


def by_package(findings: Iterable[Finding]) -> List[Package]:
    """What to upgrade first comes first: used in production, severe, named in package.json, with many advisories."""
    groups: Dict[Tuple[str, str], List[Finding]] = {}
    for f in findings:
        if is_package(f):
            groups.setdefault((f.target, str(f.evidence["package"])), []).append(f)
    packages = [Package(target, name, sorted(found, key=lambda f: (-f.severity.rank, -(f.cvss_score or 0), f.title)))
                for (target, name), found in groups.items()]
    return sorted(packages, key=lambda p: (p.dev, -p.severity.rank, not p.direct, p.not_imported, -len(p.findings), p.name))
