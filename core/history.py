"""
Scan history and the comparison of two scans.

Each scan is one file, ``history/<scan id>.jsonl``: the first line is the
metadata, the second the findings, so listing scans never loads the findings.

The comparison is careful about the word *fixed*. A finding that is absent from
the newer scan counts as fixed only if every tool that reported it ran again,
successfully and with at least the same reach (:attr:`ScanRecord.coverage`).
Otherwise it is *not rechecked*.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from core.finding import Finding, FindingStatus
from core.fingerprint import group
from core.storage import data_dir, write_private

log = logging.getLogger("nexus.history")

# {target: {tool: [what it covered, e.g. its rule packs and URLs]}}
Coverage = Dict[str, Dict[str, List[str]]]

_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{8}")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_scan_id() -> str:
    """Readable, unique, and safe as a file name."""
    return f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}"


@dataclass
class ScanRecord:
    engagement: str
    targets: List[str]
    modules: List[str]
    id: str = field(default_factory=new_scan_id)
    state: str = "done"  # done | aborted | failed
    error: Optional[str] = None
    active: bool = False
    # Path of the scope file this scan ran against, so a finding can later be
    # verified (its PoC run locally) from the same authorized scope. Optional and
    # defaulted for backward compatibility with scans recorded before this field.
    scope_path: Optional[str] = None
    started_at: str = field(default_factory=utc_now)
    finished_at: Optional[str] = None
    coverage: Coverage = field(default_factory=dict)
    failed_steps: List[str] = field(default_factory=list)  # "target: MODULE"
    tool_runs: Dict[str, List[dict]] = field(default_factory=dict)  # per target, see Module.runs
    results: Dict[str, List[Finding]] = field(default_factory=dict)

    @property
    def findings(self) -> List[Finding]:
        return [f for findings in self.results.values() for f in findings]

    def meta(self) -> dict:
        meta = asdict(self, dict_factory=lambda items: {k: v for k, v in items if k != "results"})
        meta["counts"] = severity_counts(self.findings)
        return meta


def is_active(f: Finding) -> bool:
    return f.status not in (FindingStatus.FALSE_POSITIVE, FindingStatus.FIXED)


def severity_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    """Open security findings per severity (no diagnostics, no false positives)."""
    counts: Dict[str, int] = {}
    for members in group(findings).values():
        for f in members:
            if is_active(f):
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


class ScanHistory:
    def __init__(self, base: str | Path | None = None) -> None:
        self.dir = data_dir(base) / "history"

    def _path(self, scan_id: str) -> Path:
        if not _ID.fullmatch(scan_id):  # ids come from URLs: never let one be a path
            raise KeyError(scan_id)
        return self.dir / f"{scan_id}.jsonl"

    def save(self, record: ScanRecord) -> Path:
        path = self._path(record.id)
        results = {t: [f.to_dict() for f in fs] for t, fs in record.results.items()}
        write_private(path, "".join(
            json.dumps(part, ensure_ascii=False) + "\n" for part in (record.meta(), results)))
        return path

    def list(self) -> List[dict]:
        """Metadata of all scans, newest first. Unreadable files are skipped."""
        out = []
        for path in self.dir.glob("*.jsonl"):
            if not _ID.fullmatch(path.stem):
                continue
            try:
                with path.open(encoding="utf-8") as fh:
                    meta = json.loads(fh.readline())
                if meta["id"] == path.stem and isinstance(meta["started_at"], str):
                    out.append(meta)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                log.warning("Skipping unreadable scan record %s: %s", path, exc)
        return sorted(out, key=lambda meta: meta["started_at"], reverse=True)

    def load(self, scan_id: str) -> ScanRecord:
        """Raises ``KeyError`` for an unknown id, ``ValueError`` for a damaged file."""
        path = self._path(scan_id)
        try:
            meta_line, results_line = path.read_text(encoding="utf-8").split("\n")[:2]
            meta = json.loads(meta_line)
            meta.pop("counts", None)
            results = {t: [Finding.from_dict(f) for f in fs]
                       for t, fs in json.loads(results_line).items()}
            return ScanRecord(**meta, results=results)
        except FileNotFoundError:
            raise KeyError(scan_id) from None
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"Damaged scan record: {path}") from exc

    def previous(self, record: ScanRecord) -> Optional[str]:
        """Id of the latest earlier completed scan that covers the same targets."""
        for meta in self.list():
            if (meta["id"] != record.id and meta.get("state") == "done"
                    and meta["started_at"] < record.started_at
                    and set(record.targets) <= set(meta.get("targets", ()))):
                return meta["id"]
        return None


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

@dataclass
class ScanDiff:
    """``base`` (older) against ``current`` (newer)."""

    new: List[Finding] = field(default_factory=list)
    persisting: List[Finding] = field(default_factory=list)
    fixed: List[Finding] = field(default_factory=list)          # from base
    not_rechecked: List[Finding] = field(default_factory=list)  # from base
    suppressed: List[Finding] = field(default_factory=list)     # open in base, FP now
    # "target: tool" that only the newer scan covered: its "new" may be old.
    first_checked: List[str] = field(default_factory=list)

    BUCKETS = ("new", "persisting", "fixed", "not_rechecked", "suppressed")

    def counts(self) -> Dict[str, int]:
        return {name: len(getattr(self, name)) for name in self.BUCKETS}


def _tools(f: Finding) -> List[str]:
    """Coverage keys of the tools that reported ``f`` (merged SCA: ``a+b``)."""
    if f.source_module == "sast":
        return ["semgrep"]
    return [t for t in str(f.evidence.get("tool") or f.source_module).split("+") if t]


def _rechecked(f: Finding, base: Coverage, current: Coverage) -> bool:
    before, after = base.get(f.target, {}), current.get(f.target, {})
    return all(t in after and set(before.get(t, ())) <= set(after[t]) for t in _tools(f))


def compare(base: ScanRecord, current: ScanRecord) -> ScanDiff:
    diff = ScanDiff()
    old_groups, new_groups = group(base.findings), group(current.findings)

    for fp, members in new_groups.items():
        known = sum(is_active(f) for f in old_groups.get(fp, ()))
        for f in filter(is_active, members):
            (diff.persisting if known > 0 else diff.new).append(f)
            known -= 1

    for fp, members in old_groups.items():
        old_open = [f for f in members if is_active(f)]
        now = new_groups.get(fp, [])
        # Copies beyond those still present are gone.
        gone = old_open[len(now):]
        open_now = sum(is_active(f) for f in now)
        diff.suppressed += old_open[open_now:len(now)]
        for f in gone:
            verified = _rechecked(f, base.coverage, current.coverage)
            (diff.fixed if verified else diff.not_rechecked).append(f)

    diff.first_checked = sorted(
        f"{target}: {tool}"
        for target, tools in current.coverage.items() for tool, reach in tools.items()
        if not set(reach) <= set(base.coverage.get(target, {}).get(tool, ()))
        or tool not in base.coverage.get(target, {}))
    for name in ScanDiff.BUCKETS:
        getattr(diff, name).sort(key=lambda f: -f.severity.rank)
    return diff
