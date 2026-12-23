"""
Stable identity of a finding across scans.

``Finding.id`` is random per scan and a line number moves with every edit, so
neither can answer "is this the same issue as last time?". The fingerprint is
built from what stays put instead:

* SAST  — rule + file (relative to ``code_path``) + a hash of the matched code;
* authz, finance — check + route + file;
* SCA   — package + advisory;
* DAST  — ZAP rule + site, or nuclei template + URL without parameter values;
* recon — title + location.

Two findings can share a fingerprint (the same line twice in one file), so
callers compare *groups*, not single findings.
"""

from __future__ import annotations

import hashlib
from typing import Dict, Iterable, List
from urllib.parse import parse_qsl, urlsplit

from core.finding import Finding

DIAGNOSTIC_TAG = "diagnostic"


def is_diagnostic(f: Finding) -> bool:
    """True for "tool missing / failed" notes, which are not security findings."""
    return DIAGNOSTIC_TAG in f.tags


def _url_shape(url: str) -> str:
    """URL with parameter names but without their values."""
    parts = urlsplit(url)
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
    return f"{parts.scheme}://{parts.netloc}{parts.path}" + (f"?{'&'.join(names)}" if names else "")


def _identity(f: Finding) -> List[str]:
    ev = f.evidence
    check = str(ev.get("check_id") or "")
    location = (f.location or "").replace("\\", "/")

    if f.source_module == "sca" and ev.get("package"):
        # npm audit and osv-scanner may lead with different ids of one advisory.
        ghsa = sorted(t.upper() for t in f.tags if t.upper().startswith("GHSA-"))
        return [str(ev["package"]), ghsa[0] if ghsa else check]
    if f.source_module == "sast" and check:
        path, _, line = location.rpartition(":")
        if not line.isdigit():
            path, line = location, ""
        # Without the code the line number is the only thing left to go by.
        return [check, str(ev.get("path") or path), str(ev.get("code_hash") or f"line {line}")]
    if f.source_module in ("authz", "finance") and check:
        return [check, str(ev.get("route") or ""), str(ev.get("path") or "")]
    if ev.get("tool") == "zap":
        parts = urlsplit(location)
        return [check, f"{parts.scheme}://{parts.netloc}"]
    if ev.get("tool") == "nuclei":
        return [check, str(ev.get("matcher") or ""), _url_shape(location)]
    return [f.title, location]


def fingerprint(f: Finding) -> str:
    raw = "\x00".join([f.target, f.source_module, *_identity(f)])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def group(findings: Iterable[Finding]) -> Dict[str, List[Finding]]:
    """Security findings (no diagnostics) by fingerprint, in their given order."""
    groups: Dict[str, List[Finding]] = {}
    for f in findings:
        if not is_diagnostic(f):
            groups.setdefault(fingerprint(f), []).append(f)
    return groups


def affected_places(f: Finding) -> List[str]:
    """Every place one finding covers; ZAP reports many URLs under one alert."""
    return [str(p) for p in f.evidence.get("affected") or ()]
