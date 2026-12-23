"""
Knowledge base: what a kind of vulnerability is and how to fix it.

``entries.yaml`` holds the texts (Arabic, like the report and the web UI).
:func:`lookup` picks the most specific entry for a finding:

1. a vulnerable dependency always gets the dependency entry, since upgrading is
   the fix whatever the underlying weakness;
2. an entry whose ``match`` pattern fits the finding's rule id;
3. one that fits its title or lists its CWE id (order depends on the tool);
4. the general entry of its OWASP category.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional, Tuple

import yaml

from core.finding import Finding, OwaspCategory

_FILE = Path(__file__).with_name("entries.yaml")
_DEPENDENCY = "vulnerable-dependency"
_CWE = re.compile(r"\bCWE-(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class Entry:
    id: str
    title: str
    explanation: str
    fix: str
    example: Optional[str] = None
    cwe: Tuple[int, ...] = ()
    match: Optional[re.Pattern] = None
    owasp: Optional[OwaspCategory] = None  # set only on the general entries


@lru_cache(maxsize=1)
def entries() -> Tuple[Entry, ...]:
    out = []
    for raw in yaml.safe_load(_FILE.read_text(encoding="utf-8")):
        raw = dict(raw)
        raw["cwe"] = tuple(raw.get("cwe", ()))
        if "match" in raw:
            raw["match"] = re.compile(raw["match"], re.IGNORECASE)
        if "owasp" in raw:
            raw["owasp"] = next(c for c in OwaspCategory if c.value.startswith(raw["owasp"] + ":"))
        out.append(Entry(**raw))
    return tuple(out)


def lookup(f: Finding) -> Optional[Entry]:
    """The entry that explains ``f``, or None (e.g. purely informational data)."""
    known = entries()
    if f.source_module == "sca":
        return next(e for e in known if e.id == _DEPENDENCY)

    def by_pattern(text: str) -> Optional[Entry]:
        return next((e for e in known if e.match and e.match.search(text)), None)

    def by_cwe() -> Optional[Entry]:
        numbers = [int(n) for tag in f.tags for n in _CWE.findall(tag)]
        return next((e for n in numbers for e in known if n in e.cwe), None)

    found = by_pattern(str(f.evidence.get("check_id") or ""))
    if f.source_module in ("sast", "authz", "finance"):
        # A semgrep title is a whole sentence that may mention other weaknesses,
        # an authz or finance title contains a path of the application.
        found = found or by_cwe() or by_pattern(f.title)
    else:
        # ZAP gives one CWE to many alerts; their short titles are more exact.
        found = found or by_pattern(f.title) or by_cwe()
    if found:
        return found

    if f.owasp_category == OwaspCategory.UNMAPPED:
        return None
    return next((e for e in known if e.owasp == f.owasp_category), None)
