"""One scan as shown to the user: current marks applied, compared to a base scan."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, Optional

from core.history import ScanDiff, ScanHistory, ScanRecord, compare
from core.suppressions import SuppressionStore

log = logging.getLogger("nexus.report")

AUTO = "auto"   # compare with the latest earlier scan of the same targets
NONE = "none"   # do not compare


@dataclass
class ScanView:
    record: ScanRecord
    base: Optional[ScanRecord] = None
    diff: Optional[ScanDiff] = None
    #: ``Finding.id`` -> "new" | "persisting", for findings of ``record``.
    change: Dict[str, str] = field(default_factory=dict)


def build_view(record: ScanRecord, base: Optional[ScanRecord], marks: SuppressionStore) -> ScanView:
    # Marks are applied when viewing, so adding or removing one also shows in
    # scans recorded earlier, and both sides of a comparison are judged alike.
    for scan in filter(None, (record, base)):
        marks.apply(scan.findings)
    if base is None:
        return ScanView(record)
    diff = compare(base, record)
    change = {f.id: name for name in ("new", "persisting") for f in getattr(diff, name)}
    return ScanView(record, base, diff, change)


def load_view(history: ScanHistory, marks: SuppressionStore, record: ScanRecord,
              base: str = AUTO) -> ScanView:
    """Raises ``KeyError`` / ``ValueError`` when an explicitly named base cannot be loaded."""
    if base == NONE:
        return build_view(record, None, marks)
    if base != AUTO:
        return build_view(record, history.load(base), marks)
    previous = history.previous(record)
    try:
        return build_view(record, history.load(previous) if previous else None, marks)
    except (KeyError, ValueError) as exc:
        log.warning("Not compared with the previous scan: %s", exc)
        return build_view(record, None, marks)
