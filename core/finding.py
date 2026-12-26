"""
Unified Finding schema.

Every module in the framework — Recon, SAST, DAST, Analysis — emits results as
``Finding`` objects with the *same* structure. A single, stable schema from
phase 1 means the Analysis, Reporter and Knowledge-Base layers (added in later
phases) can consume any module's output without special-casing.

The schema is intentionally tool-agnostic: it maps every raw tool output onto a
small, well-defined set of fields (severity, OWASP category, target, evidence,
status) so findings from semgrep, ZAP, nuclei, nmap, etc. are comparable and
de-duplicable.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Severity ranking, aligned loosely with CVSS qualitative bands."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        return order.index(self)


class OwaspCategory(str, Enum):
    """
    OWASP Top 10 (2021) categories plus a neutral ``UNMAPPED`` default.

    Modules classify into one of these so the Reporter can group findings the
    way security teams expect. ``UNMAPPED`` is used for purely informational
    recon data that does not represent a weakness on its own.
    """

    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_INTEGRITY_FAILURES = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"
    UNMAPPED = "UNMAPPED"


class FindingStatus(str, Enum):
    """
    Lifecycle of a finding as it moves through the pipeline.

    ``OPEN``      — raw, as reported by a scanning module.
    ``CONFIRMED`` — verified by the Analysis layer or a PoC (future phases).
    ``FALSE_POSITIVE`` — dismissed by Analysis / Knowledge-Base.
    ``FIXED``     — remediated and re-checked.
    """

    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"


class VerificationStatus(str, Enum):
    """
    Result of *actively verifying* a finding by running a PoC against a local
    copy and judging the response (see :mod:`poc.verifier`).

    This is independent of :class:`FindingStatus`: a finding can be ``OPEN``
    while its verification is still ``NOT_RUN``. Verification only ever adds
    evidence; it is produced by executing a proof-of-concept, never by a static
    guess.

    ``NOT_RUN``       — no PoC was executed for this finding (the default).
    ``CONFIRMED``     — the PoC ran locally and the response proves the weakness.
    ``REJECTED``      — the PoC ran locally and the app handled it safely
                        (strong signal the finding is a false alarm).
    ``UNVERIFIABLE``  — a PoC exists but the response is inconclusive, or the
                        class cannot be judged automatically (needs a human).
    """

    NOT_RUN = "not_run"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    UNVERIFIABLE = "unverifiable"


@dataclass
class Finding:
    """
    A single, structured security finding.

    Required fields describe *what* and *where*; optional fields carry the
    evidence and remediation context that later phases enrich.
    """

    # What
    title: str
    severity: Severity
    owasp_category: OwaspCategory

    # Where — the authorized target this finding belongs to (name from scope.yaml).
    target: str

    # Provenance
    source_module: str
    status: FindingStatus = FindingStatus.OPEN
    # Active verification outcome (filled only after a PoC runs locally). Any
    # supporting proof is stored under ``evidence["verification"]``.
    verification: VerificationStatus = VerificationStatus.NOT_RUN

    # Identity & timing
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    # Detail
    description: str = ""
    # Free-form, tool-specific proof: request/response, code location, port banner, etc.
    evidence: Dict[str, Any] = field(default_factory=dict)
    # Where exactly on the target: URL path, file:line, host:port, ...
    location: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    # Optional CVSS 3.1 base score when a module/analysis can compute one.
    cvss_score: Optional[float] = None
    # CVE / CWE / rule ids for de-duplication and knowledge-base lookups.
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain JSON-serialisable dict (enums become their values)."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["owasp_category"] = self.owasp_category.value
        data["status"] = self.status.value
        data["verification"] = self.verification.value
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        """Rebuild a Finding from a dict produced by :meth:`to_dict`."""
        data = dict(data)
        data["severity"] = Severity(data["severity"])
        data["owasp_category"] = OwaspCategory(data["owasp_category"])
        data["status"] = FindingStatus(data.get("status", FindingStatus.OPEN.value))
        data["verification"] = VerificationStatus(
            data.get("verification", VerificationStatus.NOT_RUN.value))
        return cls(**data)


def findings_to_json(findings: List[Finding], indent: int = 2) -> str:
    """Serialise a list of findings to a JSON array string."""
    return json.dumps([f.to_dict() for f in findings], indent=indent, ensure_ascii=False)
