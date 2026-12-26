"""
The :class:`Poc` value object: one proof-of-concept for one finding.

A PoC is always a piece of *text* (a raw HTTP request, a short script, or
manual steps). When — and only when — it is an HTTP request we know how to
replay, it also carries a structured :attr:`Poc.request` that
:mod:`poc.runner` can send against a *local* target. Everything here is inert
data; nothing in this module performs I/O.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional

# Shown next to every PoC, in every surface (report, web UI, JSON). The single
# source of truth for the "local copies only" rule.
WARNING_AR = (
    "تحذير: هذا الإثبات (PoC) لأغراض التحقق فقط. شغّله على نسخة محلية تملكها "
    "(localhost / 127.0.0.1 أو هدف is_local في scope.yaml). تشغيله على بيئة "
    "الإنتاج أو على أي نظام لا تملكه أو لا تملك إذناً صريحاً باختباره ممنوع."
)


@dataclass
class HttpRequest:
    """A replayable HTTP request. Redirects are never followed when run."""

    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = {"method": self.method, "url": self.url, "headers": dict(self.headers)}
        if self.body is not None:
            data["body"] = self.body
        return data

    def as_raw(self) -> str:
        """Render as a raw HTTP/1.1 request, for display."""
        from urllib.parse import urlsplit

        parts = urlsplit(self.url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = [f"{self.method} {path} HTTP/1.1", f"Host: {parts.netloc}"]
        for key, value in self.headers.items():
            lines.append(f"{key}: {value}")
        raw = "\r\n".join(lines) + "\r\n\r\n"
        if self.body:
            raw += self.body
        return raw


@dataclass
class Poc:
    """
    A single proof-of-concept tied to one finding.

    Attributes
    ----------
    finding_id:
        The :class:`~core.finding.Finding` this PoC demonstrates.
    vuln_type:
        Stable vulnerability-class key (e.g. ``"sql-injection"``) — chosen by
        :func:`poc.generators.classify`.
    title / summary:
        Arabic heading and one-line description of what the PoC shows.
    language:
        ``"http"`` | ``"bash"`` | ``"python"`` | ``"text"`` — how ``content``
        should be read/highlighted.
    content:
        The PoC itself, as text. Always present, always safe to display.
    runnable:
        True only when :attr:`request` is set and the runner can replay it.
    request:
        The structured HTTP request, when runnable.
    expected:
        Arabic note: what a *vulnerable* response looks like vs. a safe one.
    warning:
        The fixed production-use warning (see :data:`WARNING_AR`).
    run:
        Filled in by :mod:`poc.runner` after an explicit, local-only execution.
    """

    finding_id: str
    vuln_type: str
    title: str
    summary: str
    language: str
    content: str
    runnable: bool = False
    request: Optional[HttpRequest] = None
    expected: str = ""
    warning: str = WARNING_AR
    run: Optional[Dict[str, Any]] = None
    #: Machine-checkable rules the verifier applies to a *run* response to reach
    #: a confirmed / rejected verdict. ``None`` means this class cannot be judged
    #: automatically (a human decides). See :mod:`poc.verifier` for the schema.
    check: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["request"] = self.request.to_dict() if self.request else None
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Poc":
        data = dict(data)
        req = data.get("request")
        data["request"] = HttpRequest(**req) if req else None
        return cls(**data)
