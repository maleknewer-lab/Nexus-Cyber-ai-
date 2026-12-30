"""
What the modules that judge routes have in common (:mod:`modules.authz`,
:mod:`modules.finance`).

* :func:`read_access`: which login and role checks a route goes through;
* :class:`Check` and :class:`Hit`: a weakness to look for, and one place where it may be;
* :class:`RouteModule`: reads the routes of a target and turns each hit into a
  :class:`~core.finding.Finding` with a manual test plan.

These modules read source code. They send nothing to the application.
"""

from __future__ import annotations

import abc
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core.finding import Finding, OwaspCategory, Severity
from core.module_base import Module
from core.scope import Scope, Target, TargetType
from modules.routes import Call, Route, read_routes

MANUAL_TEST_TAG = "manual-test"

# ---- reading checks out of code ---------------------------------------------

_I = re.IGNORECASE
_AUTH_NAME = re.compile(
    r"auth(?!or(?!i))|log(?:ged)?_?in|signed_?in|jwt|passport|token|protect|(?<!frame)guard|current_?user|"
    r"(?:require|verify|ensure|check)_?(?:user|session)|deny|forbid", _I)
_NOT_AUTH_NAME = re.compile(r"csrf|captcha|limit|upload|parser", _I)
_READS = re.compile(r"(?:get|fetch|list|find|load|look_?up|search|read|count|has|is)(?![a-z])")
_ROLE_NAME = re.compile(
    r"admin|role|permi(?:t|ssion)|authorize(?!d)|(?:^|\.)can(?=[A-Z(]|$)|\bacl\b|rbac|ability|policy|owner|staff|"
    r"superuser|restrict|deny", _I)
_USER = re.compile(
    r"\b(?:req|request|ctx|context)\.(?:user|auth|currentUser|userId|account|token|decoded|jwt)\b|"
    r"\bsession\.(?:user|uid|account|passport)\w*|\blocals\.\w*(?:user|account)\w*|\bstate\.user\b|\bcurrentUser\b|"
    r"\bloggedIn\w*|\{[^{}]*\b(?:user|auth|userId)\b[^{}]*\}\s*(?::[^=\n]+)?=\s*(?:req|request|ctx|res\.locals)\b|"
    r"\(\s*\{[^{}]*\b(?:user|auth|userId)\b[^{}]*\}[^)]*,\s*res\b", _I)
_REFUSES_ANONYMOUS = re.compile(
    r"\b401\b|unauthori[sz]ed|unauthenticated|isAuthenticated\s*\(|express-?jwt|passport\.authenticate|jwt\.verify\s*\(", _I)
REFUSES = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden|denied|\bthrow\b|\bnext\s*\(\s*[\w'\"]|redirect\s*\(", _I)
_PASSES_ON = re.compile(r"\bnext\s*\(\s*\)|express-?jwt", _I)
ROLE = re.compile(r"\brole|is_?(?:super)?admin|permission|\bability\b|\bscopes?\b", _I)


#: (err, req, res, next): Express runs these after a failure, never before a route.
_ERROR_HANDLER = re.compile(r"\(\s*_?e(?:rr(?:or)?)?\b[^(),]*,\s*_?req\w*\b[^(),]*,[^()]*,\s*_?next\b", _I)


def is_auth(call: Call) -> bool:
    if call.checks_login is not None:
        return call.checks_login
    if _ERROR_HANDLER.search(call.body):
        return False
    named = bool(_AUTH_NAME.search(call.name)) and not _NOT_AUTH_NAME.search(call.name)
    if not call.body:
        return named or is_role(call)
    return bool(_REFUSES_ANONYMOUS.search(call.body)
                or (REFUSES.search(call.body) and (named or _USER.search(call.body))))


def is_role(call: Call) -> bool:
    if call.checks_role is not None:
        return call.checks_role
    if not call.body:
        return bool(_ROLE_NAME.search(call.name) or (_AUTH_NAME.search(call.name) and ROLE.search(call.arguments)))
    return bool(ROLE.search(call.body) and REFUSES.search(call.body)) or bool(
        _ROLE_NAME.search(call.name) and REFUSES.search(call.body))


@dataclass
class Access:
    """Who gets through to the code of a route, as far as the code shows it."""

    before: List[Call]   # the steps before the handler
    handler: Call
    behind: str          # code of those steps
    given: Set[str]      # names under which they hand the user on
    role: bool           # a role check is visible
    knows_user: bool     # the current user takes part beyond the login check
    login: bool          # a login check is visible


def read_access(route: Route) -> Access:
    handler, before = route.handler, list(route.middleware)
    if is_auth(handler) and (not handler.body or _PASSES_ON.search(handler.body)):
        # app.get('/x', isLoggedIn) alone: what answers is added elsewhere, e.g. by a library.
        before, handler = [*before, handler], Call("")
    behind = "\n".join(c.body for c in before)
    role = any(map(is_role, before)) or bool(handler.checks_role) or handler.checks_role is None and bool(
        ROLE.search(handler.body) and REFUSES.search(handler.body) and _USER.search(handler.body))
    # req.member = ..., req.body.UserId = ...
    given = set(re.findall(r"\breq(?:uest)?\.(?:body\.|query\.|params\.)?(\w+)\s*=(?!=)", behind)) - {"body", "query", "params"}
    knows_user = route.facts.uses_identity if route.facts else bool(_USER.search(handler.body)) or any(
        re.search(rf"\breq(?:uest)?\.(?:\w+\.)?{re.escape(name)}\b", handler.body) for name in given)
    login = role or knows_user or any(map(is_auth, before)) or (
        bool(_REFUSES_ANONYMOUS.search(handler.body)) if handler.checks_login is None else handler.checks_login)
    return Access(before, handler, behind, given, role, knows_user, login)


def changes_data(route: Route) -> bool:
    return not _READS.match(route.path) if route.method == "ACTION" else route.method != "GET"


def words_of(path: str) -> Tuple[Set[str], Set[str]]:
    """The words of a path, parameters left out: as written, and in the singular."""
    fixed = "/".join(p for p in path.split("/") if not p.startswith((":", "{")))
    raw = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", fixed)}
    raw |= {p.lower() for p in fixed.split("/")}
    return raw, {re.sub(r"(?<!s)s$", "", w[:-3] + "y" if w.endswith("ies") else w) for w in raw}


def body_fields(code: str) -> Set[str]:
    """Names of request-body fields the code reads."""
    names = set(re.findall(r"\breq(?:uest)?\.body\??\.(\w+)", code))
    for group in re.findall(r"\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*(?:await\s+)?req(?:uest)?\.body\b", code):
        names |= {re.split(r"[:=]", part)[0].strip() for part in group.split(",")}
    return {n for n in names if n}


# ---- weaknesses and where they may be ---------------------------------------------

@dataclass(frozen=True)
class Check:
    owasp: OwaspCategory
    cwe: str
    suspicion: str  # title when no check is visible
    test: str       # title when one is, "" if that is not worth a test
    reason: str
    setup: str
    steps: Tuple[str, ...]
    safe: str
    vulnerable: str
    account: str = "TOKEN_USER_B"  # "" sends the request without a login
    body: str = ""              # JSON to send, as an example
    related: bool = False       # list the other changing routes of the resource
    needs_login: bool = False   # is about a login check that is missing
    #: A step before the handler could hold the check. False: only the code itself counts.
    before_counts: bool = True


@dataclass
class Hit:
    check: str
    severity: Severity  # INFO: a check is visible, test it
    detail: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    body: str = ""  # instead of that of the check


# ---- findings -------------------------------------------------------------------

class RouteModule(Module):
    """Reads the routes of the source code and reports what :meth:`assess` sees on each."""

    supported_types = (TargetType.WEB,)
    checks: Dict[str, Check] = {}

    def prepare(self, target: Target) -> None:
        """Read what holds for the whole application, before its routes are judged."""

    @abc.abstractmethod
    def assess(self, route: Route) -> List[Hit]:
        """What to look at on one route."""

    @abc.abstractmethod
    def inventory(self, target: Target, routes: Sequence[Route]) -> List[Finding]:
        """An overview of the routes."""

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        label = self.name.upper()
        if not target.code_path:
            return [self._gap(target, f"{label} skipped: no code_path",
                              f"Target {target.name!r} has no `code_path` in scope.yaml. "
                              "Routes are read from the source code.")]
        if not Path(target.code_path).is_dir():
            return [self._gap(target, f"{label} skipped: code_path not found",
                              f"code_path {target.code_path} is not a folder on this machine.")]
        found = read_routes(target.code_path)
        routes = found.routes
        gaps = [self._gap(target, f"{label}: part of the application not read", text,
                          # Not a coverage key: what was read still counts.
                          "tool:other-framework" if routes else None) for text in found.gaps]
        if not routes:
            return gaps or [self._gap(target, f"{label}: no routes found",
                                      "Express and Next.js applications are understood. Others need a manual review.")]
        self.prepare(target)
        findings = [*gaps, *self.inventory(target, routes)]
        for route in routes:
            findings += [self._finding(target, route, hit, routes) for hit in self.assess(route)]
        return findings

    # ---- findings -----------------------------------------------------

    def _finding(self, target: Target, route: Route, hit: Hit, routes: Sequence[Route]) -> Finding:
        check = self.checks[hit.check]
        is_test = hit.severity == Severity.INFO
        severity = hit.severity
        description = ["في الكود تحقق ظاهر أو لا يمكن الحكم منه، ويبقى أن يؤكده الاختبار." if is_test else
                       check.reason + " هذا اشتباه من قراءة الكود وليس ثغرة مؤكدة."]
        if hit.detail:
            description.append(hit.detail)
        if not route.mounted and check.before_counts:
            description.append("لم يُعثر على مكان ربط هذا الراوتر بالتطبيق، فقد يكون المسار الكامل مختلفاً "
                               "وقد توجد تحققات قبله لا تظهر هنا.")
            severity = min(severity, Severity.LOW, key=lambda s: s.rank)
        if route.unsure and check.needs_login:
            description.append(f"في {route.unsure} تحقق مشروط بالمسار، فتأكد أنه يشمل هذا المسار.")
            severity = min(severity, Severity.LOW, key=lambda s: s.rank)
        if route.method == "ACTION":
            description.append("يمكن استدعاء server action مباشرة بطلب POST، حتى لو كانت الصفحة التي تستخدمها محمية.")
        name = route.name
        return Finding(
            # Isolated (LRI/PDI), or the slashes jump sides in the right-to-left title.
            title=f"{check.test if is_test else check.suspicion}: \u2066{name}\u2069",
            severity=severity, owasp_category=check.owasp, target=target.name, source_module=self.name,
            description=" ".join(description),
            location=f"{Path(target.code_path) / route.file}:{route.line}",
            evidence={
                # A suspicion that got its check becomes a test: a different id, so the
                # comparison of two scans shows the suspicion as fixed.
                "check_id": hit.check + ("-test" if is_test else ""),
                "route": name, "path": route.file, "handler": route.handler.label,
                "middleware": guards_of(route.middleware),
                "confidence": "LOW" if not route.mounted or not route.handler.body else "MEDIUM",
                **hit.evidence,
                "test_plan": {
                    "setup": check.setup, "steps": list(check.steps),
                    "request": _request(target, route, check.account, hit.body or check.body),
                    "safe": check.safe, "vulnerable": check.vulnerable,
                    "related": _related(route, routes) if check.related else [],
                },
            },
            tags=[hit.check, check.cwe] + ([MANUAL_TEST_TAG] if is_test else []),
        )

    def _gap(self, target: Target, title: str, description: str, tag: Optional[str] = None) -> Finding:
        return Finding(
            title=title, severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED, target=target.name,
            source_module=self.name, description=description, tags=[self.name, "diagnostic"] + ([tag] if tag else []))


def guards_of(middleware: Iterable[Call]) -> List[str]:
    """Labels of the steps that check a login or a role."""
    return list(dict.fromkeys(c.label for c in middleware if is_auth(c) or is_role(c)))


def _related(route: Route, routes: Sequence[Route]) -> List[str]:
    """Other state-changing routes on the same resource: the rest of the workflow."""
    def resource(r: Route) -> Optional[str]:
        fixed = [p for p in r.path.split("/") if p and not p.startswith(":") and not re.fullmatch(r"api|rest|v\d+", p)]
        return fixed[0].lower() if fixed else None

    if route.method == "ACTION":
        return sorted({r.name for r in routes if r is not route and r.method == "ACTION" and r.file == route.file})[:15]
    return sorted({r.name for r in routes
                   if r is not route and r.method != "ACTION" and r.method != "GET" and resource(r) == resource(route)})[:15]


def _request(target: Target, route: Route, account: str, body: str = "") -> str:
    if route.method == "ACTION":
        # The id of an action is generated at build time, so there is no fixed request.
        login = f"كوكيز الحساب {account}" if account else "دون كوكيز"
        return (f"{route.path}: شغّلها من الصفحة، ثم من أدوات المطور (Network) انسخ الطلب بخيار Copy as cURL، "
                f"وأعد إرساله {login} بعد تغيير القيم."
                + (f" مثال على القيم: {body}" if body else ""))
    base = target.urls[0].rstrip("/") if target.urls else "BASE_URL"
    path = re.sub(r":(\w+)(?:\([^)]*\))?[?*]?", lambda m: f"{m.group(1).upper()}_OF_USER_A", route.path)
    curl = "curl.exe" if os.name == "nt" else "curl"  # "curl" is another command in PowerShell
    method = "POST" if route.method == "ALL" else route.method
    login = f' -H "Authorization: Bearer {account}"' if account else ""
    if os.name == "nt":
        body = body.replace('"', '\\"')  # Windows PowerShell drops plain ones
    data = f""" -H "Content-Type: application/json" -d '{body}'""" if body else ""
    return f'{curl} -i -X {method} "{base}{path}"{login}{data}'
