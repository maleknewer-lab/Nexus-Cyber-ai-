"""
False-positive marks that carry over to later scans.

A mark applies to a finding's fingerprint, and only while nothing about it got
worse. The finding is reported again when it

* appears more often in the same file than when it was marked,
* affects a URL/parameter it did not affect then (ZAP alerts), or
* has a higher severity than then.

Marks change a finding's status, never delete it, and can be removed again.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List, Sequence

from core.finding import Finding, FindingStatus, Severity
from core.fingerprint import affected_places, group
from core.history import utc_now
from core.storage import data_dir, write_private

log = logging.getLogger("nexus.suppressions")

_BY = "suppressed_by"
_BY_USER = "user_mark"


class SuppressionStore:
    def __init__(self, base: str | Path | None = None) -> None:
        self.path = data_dir(base) / "false_positives.json"

    def _read(self) -> Dict[str, dict]:
        """Raises ``ValueError`` when the file exists but cannot be understood."""
        try:
            marks = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except ValueError as exc:
            raise ValueError(f"Damaged false-positive file: {self.path}") from exc
        if not isinstance(marks, dict) or not all(isinstance(m, dict) for m in marks.values()):
            raise ValueError(f"Damaged false-positive file: {self.path}")
        return marks

    def all(self) -> Dict[str, dict]:
        """``{fingerprint: mark}``."""
        return self._read()

    def add(self, fp: str, findings: Sequence[Finding], reason: str = "") -> dict:
        """Mark ``fp`` as false positive, judged on ``findings`` of one scan."""
        members = group(findings).get(fp)
        if not members:
            raise KeyError(fp)
        first = members[0]
        mark = {
            "target": first.target, "title": first.title, "location": first.location,
            "module": first.source_module, "reason": reason.strip(), "marked_at": utc_now(),
            "severity": max((f.severity for f in members), key=lambda s: s.rank).value,
            "occurrences": len(members),
            "affected": sorted({p for f in members for p in affected_places(f)}),
        }
        marks = self._read()  # a damaged file raises here instead of being overwritten
        marks[fp] = mark
        write_private(self.path, json.dumps(marks, ensure_ascii=False, indent=2))
        return mark

    def remove(self, fp: str) -> None:
        marks = self._read()
        del marks[fp]
        write_private(self.path, json.dumps(marks, ensure_ascii=False, indent=2))

    def apply(self, findings: Sequence[Finding]) -> None:
        """Set statuses from the current marks, undoing marks removed since."""
        try:
            marks = self._read()
        except (OSError, ValueError) as exc:
            # Showing too much is the safe side.
            log.warning("False-positive marks ignored: %s", exc)
            marks = {}
        for fp, members in group(findings).items():
            for f in members:
                if f.evidence.get(_BY) == _BY_USER:
                    f.status = FindingStatus.OPEN
                    for key in (_BY, "suppressed_reason"):
                        f.evidence.pop(key, None)
            mark = marks.get(fp)
            if mark is None or not self._still_covers(mark, members):
                continue
            for f in members:
                if f.status != FindingStatus.FALSE_POSITIVE:
                    f.status = FindingStatus.FALSE_POSITIVE
                    f.evidence[_BY] = _BY_USER
                    f.evidence["suppressed_reason"] = mark.get("reason") or "marked as false positive"

    @staticmethod
    def _still_covers(mark: dict, members: List[Finding]) -> bool:
        try:
            limit = Severity(mark["severity"]).rank
            return (len(members) <= int(mark["occurrences"])
                    and all(f.severity.rank <= limit for f in members)
                    and {p for f in members for p in affected_places(f)} <= set(mark["affected"]))
        except (KeyError, TypeError, ValueError):
            return False


def is_user_mark(f: Finding) -> bool:
    return f.evidence.get(_BY) == _BY_USER
