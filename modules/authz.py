"""
Authorization and business-logic module (assisted, capability tier T3).

Whether user B may open user A's invoice, or whether a booking can be confirmed
without paying, depends on what the application is *meant* to do. No scanner can
decide that. This module does the part a machine can do:

1. it maps the routes of an application from its source code (:mod:`modules.routes`,
   one reader per framework), with the login and role checks before each;
2. it points out where a check that should be there is not visible;
3. for each sensitive route it writes a manual test: accounts needed, steps,
   request to send, and what a safe or vulnerable answer looks like.

Every result is a :class:`~core.finding.Finding`. Two kinds:

* a *suspicion* (low to high severity): the code shows no check;
* a *test* (info severity, tag ``manual-test``): a check is visible, but only a
  test shows whether it is right.

Neither is a confirmed vulnerability. Nothing is sent to the application: the
requests are text for the person who tests, on a local or staging copy.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core.finding import Finding, OwaspCategory, Severity
from core.module_base import Module
from core.scope import Scope, Target, TargetType
from modules.routes import Call, Route, read_routes

MANUAL_TEST_TAG = "manual-test"

# ---- vocabulary ------------------------------------------------------------

_ADMIN = {"admin", "administrator", "superadmin", "superuser", "backoffice", "staff", "internal", "manage",
          "management", "moderator", "role", "permission", "impersonate", "audit", "debug"}
_SENSITIVE = {"user", "account", "profile", "customer", "client", "member", "employee", "tenant", "company",
              "payment", "invoice", "billing", "order", "booking", "reservation", "subscription", "transaction",
              "wallet", "card", "refund", "payout", "report", "export", "backup", "document", "upload", "message",
              "address", "vehicle", "setting", "config", "log", "key", "secret", "token"}
# Meant to work without a login. Compared with the words as written: "contact" is
# a form, "contacts" is data.
_PUBLIC = {"login", "signin", "signup", "register", "registration", "logout", "signout", "forgot", "reset",
           "refresh", "csrf", "captcha", "health", "healthz", "ping", "contact", "newsletter", "oauth", "callback",
           "search", "public"}
_ACTIONS = {"approve", "confirm", "pay", "payment", "checkout", "refund", "cancel", "complete", "finish",
            "activate", "publish", "transfer", "withdraw", "redeem", "coupon", "voucher", "checkin", "submit",
            "release", "accept", "reject", "ship", "deliver", "extend", "renew", "upgrade", "subscribe"}
_WEBHOOK = {"webhook", "webhooks", "ipn"}

_I = re.IGNORECASE
_ID_PARAM = re.compile(r"(?:^|_)id$|Id$|ID$|uuid|guid|number$|code$|ref$|reference|plate|email|username", 0)
_OWNER_FIELD = re.compile(r"^(?:user|owner|account|customer|client|member|company|tenant)_?id$", _I)
_MONEY_FIELD = re.compile(r"^(?:unit|total|final|sub)?_?(?:price|amount|total|cost|fee|discount)$", _I)

# ---- reading checks out of code ---------------------------------------------

_AUTH_NAME = re.compile(
    r"auth(?!or(?!i))|log(?:ged)?_?in|signed_?in|jwt|passport|token|protect|(?<!frame)guard|current_?user|"
    r"(?:require|verify|ensure|check)_?(?:user|session)|deny|forbid", _I)
_NOT_AUTH_NAME = re.compile(r"csrf|captcha|limit|upload|parser", _I)
# /api/auth/[...nextauth] belongs to Auth.js; tRPC checks each operation (reported as a gap).
_LIBRARY = re.compile(r"/auth/:\w+\*|/trpc/:")
_READS = re.compile(r"(?:get|fetch|list|find|load|search|read|count|has|is)(?![a-z])")
_PUBLIC_ACTION = re.compile(
    r"(?:handle|do|submit|send)?_?(?:sign_?(?:in|up|out)|log_?(?:in|out)|register|forgot|reset_?password|authenticate|"
    r"contact|magic_?link|newsletter)", _I)
_ROLE_NAME = re.compile(
    r"admin|role|permi(?:t|ssion)|authorize(?!d)|(?:^|\.)can(?=[A-Z(]|$)|\bacl\b|rbac|ability|policy|owner|staff|"
    r"superuser|restrict|deny", _I)
_DENY_ALL = re.compile(r"(?:^|\.)(?:deny|forbid|block)_?(?:all|access)?$", _I)

_USER = re.compile(
    r"\b(?:req|request|ctx|context)\.(?:user|auth|currentUser|userId|account|token|decoded|jwt)\b|"
    r"\bsession\.(?:user|uid|account|passport)\w*|\blocals\.\w*(?:user|account)\w*|\bstate\.user\b|\bcurrentUser\b|"
    r"\bloggedIn\w*|\{[^{}]*\b(?:user|auth|userId)\b[^{}]*\}\s*(?::[^=\n]+)?=\s*(?:req|request|ctx|res\.locals)\b|"
    r"\(\s*\{[^{}]*\b(?:user|auth|userId)\b[^{}]*\}[^)]*,\s*res\b", _I)
_REFUSES_ANONYMOUS = re.compile(
    r"\b401\b|unauthori[sz]ed|unauthenticated|isAuthenticated\s*\(|express-?jwt|passport\.authenticate|jwt\.verify\s*\(", _I)
_REFUSES = re.compile(r"\b40[13]\b|unauthori[sz]ed|forbidden|denied|\bthrow\b|\bnext\s*\(\s*[\w'\"]|redirect\s*\(", _I)
_PASSES_ON = re.compile(r"\bnext\s*\(\s*\)|express-?jwt", _I)
_ROLE = re.compile(r"\brole|is_?(?:super)?admin|permission|\bability\b|\bscopes?\b", _I)
_SIGNATURE = re.compile(r"signature|hmac|constructEvent|timingSafeEqual|verifyWebhook", _I)
_STATE = re.compile(r"status(?!\s*\()|\bstate\b|stage|\bis?_?paid|expire|\bused|approved|completed|cancel+ed|confirmed", _I)
_WHOLE_BODY = re.compile(r"(?:[(,]|\.\.\.|\b(?:data|\$set)\s*:)\s*req\.body\s*[,)}]")
_VALIDATES = re.compile(r"valid|schema|joi|zod|celebrate|dto|sanitize", _I)


def _is_auth(call: Call) -> bool:
    if call.checks_login is not None:
        return call.checks_login
    named = bool(_AUTH_NAME.search(call.name)) and not _NOT_AUTH_NAME.search(call.name)
    if not call.body:
        return named or _is_role(call)
    return bool(_REFUSES_ANONYMOUS.search(call.body)
                or (_REFUSES.search(call.body) and (named or _USER.search(call.body))))


def _is_role(call: Call) -> bool:
    if call.checks_role is not None:
        return call.checks_role
    if not call.body:
        return bool(_ROLE_NAME.search(call.name) or (_AUTH_NAME.search(call.name) and _ROLE.search(call.arguments)))
    return bool(_ROLE.search(call.body) and _REFUSES.search(call.body)) or bool(
        _ROLE_NAME.search(call.name) and _REFUSES.search(call.body))


def _words(path: str) -> Tuple[Set[str], Set[str]]:
    """The words of a path, parameters left out: as written, and in the singular."""
    fixed = "/".join(p for p in path.split("/") if not p.startswith((":", "{")))
    raw = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", fixed)}
    raw |= {p.lower() for p in fixed.split("/")}
    return raw, {re.sub(r"(?<!s)s$", "", w[:-3] + "y" if w.endswith("ies") else w) for w in raw}


def _body_fields(code: str) -> Set[str]:
    """Names of request-body fields the code reads."""
    names = set(re.findall(r"\breq(?:uest)?\.body\??\.(\w+)", code))
    for group in re.findall(r"\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*(?:await\s+)?req(?:uest)?\.body\b", code):
        names |= {re.split(r"[:=]", part)[0].strip() for part in group.split(",")}
    return {n for n in names if n}


# ---- the tests ----------------------------------------------------------------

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


_A01, _A04 = OwaspCategory.A01_BROKEN_ACCESS_CONTROL, OwaspCategory.A04_INSECURE_DESIGN

CHECKS: Dict[str, Check] = {
    "authz-missing-auth": Check(
        _A01, "CWE-862", "مسار حساس دون تحقق ظاهر من تسجيل الدخول", "",
        "لا تظهر في الكود أي خطوة تتحقق من تسجيل الدخول قبل هذا المسار.",
        "لا تحتاج إلى حساب. جهّز سجلاً تجريبياً واحداً على الأقل ليعمل عليه المسار.",
        ("أرسل الطلب دون أي توكن أو كوكيز.",
         "أعد الإرسال بتوكن تالف أو منتهي الصلاحية.",
         "تحقق من قاعدة البيانات: هل نُفّذت العملية رغم رسالة الخطأ؟"),
        "رد 401 أو تحويل إلى صفحة الدخول، دون أي تغيير في البيانات.",
        "رد ناجح، أو بيانات في الرد، أو تغيّر في قاعدة البيانات.", account=""),
    "authz-privilege": Check(
        _A01, "CWE-863", "مسار إداري دون تحقق ظاهر من الدور", "اختبار تصعيد الصلاحيات",
        "المسار إداري ويتطلب تسجيل الدخول، لكن لا يظهر في الكود تحقق من دور المستخدم.",
        "حساب مدير، وحساب مستخدم عادي.",
        ("نفّذ الطلب بحساب المدير وتأكد أنه يعمل.",
         "أعد الطلب نفسه بتوكن المستخدم العادي.",
         "جرّب المسار بطرق HTTP أخرى (GET وPOST وPUT وDELETE) بالحساب العادي."),
        "رد 403 أو 404 للمستخدم العادي في كل الحالات.",
        "حصول المستخدم العادي على الرد نفسه أو تنفيذ العملية.", account="TOKEN_NORMAL_USER"),
    "authz-idor": Check(
        _A01, "CWE-639", "احتمال الوصول إلى بيانات مستخدم آخر (IDOR)", "اختبار الوصول إلى بيانات مستخدم آخر (IDOR)",
        "يحدد الطلب السجل بمعرّف، ولا يظهر في كود المسار ربط بين السجل والمستخدم الحالي.",
        "حسابان عاديان: المستخدم أ والمستخدم ب، ولكل منهما سجل خاص به.",
        ("سجّل الدخول بحساب أ وخذ معرّف سجل يخصه.",
         "أرسل الطلب بتوكن المستخدم ب مع معرّف سجل المستخدم أ.",
         "إن كان المعرّف رقماً متسلسلاً فجرّب الأرقام المجاورة.",
         "تحقق بحساب أ أن سجله لم يتغير."),
        "رد 403 أو 404، وسجل المستخدم أ كما هو.",
        "ظهور بيانات المستخدم أ أو تغيّرها."),
    "authz-role-field": Check(
        _A01, "CWE-915", "احتمال رفع الصلاحية بإضافة حقول إلى الطلب", "",
        "يُحفظ جسم الطلب كاملاً في بيانات المستخدم، فقد يقبل حقولاً لا تظهر في النموذج.",
        "حساب مستخدم عادي.",
        ("أرسل الطلب المعتاد وسجّل الرد.",
         "أعد إرساله بعد إضافة حقول مثل role وisAdmin وpermissions وbalance بأسمائها الفعلية في قاعدة البيانات.",
         "اقرأ بيانات الحساب من جديد وتحقق من هذه الحقول."),
        "تجاهل الحقول الإضافية أو رفض الطلب برد 400.",
        "تغيّر الدور أو أي حقل لا يُسمح للمستخدم بتعديله.", account="TOKEN_NORMAL_USER"),
    "authz-price": Check(
        _A04, "CWE-472", "قيمة مالية تأتي من المتصفح", "",
        "يقرأ الخادم مبلغاً أو خصماً من جسم الطلب، ويستطيع المستخدم تغييره قبل الإرسال.",
        "حساب عادي وبيئة دفع تجريبية (sandbox).",
        ("نفّذ العملية كاملة مرة واحدة وسجّل الطلب.",
         "أعد الطلب بمبلغ أصغر، ثم صفر، ثم رقم سالب.",
         "قارن المبلغ المحفوظ والمدفوع بالسعر الحقيقي."),
        "يحسب الخادم المبلغ بنفسه ويتجاهل القيمة المرسلة أو يرفضها.",
        "حفظ العملية أو دفعها بالمبلغ الذي أرسلته."),
    "authz-workflow": Check(
        _A04, "CWE-841", "خطوة في سير العمل دون فحص ظاهر للحالة", "اختبار تجاوز خطوات سير العمل",
        "ينفّذ المسار خطوة في سير عمل، ولا يظهر في كوده فحص لحالة السجل قبل التنفيذ.",
        "حساب عادي وسجل جديد لم يمر بالخطوات السابقة.",
        ("ارسم الترتيب الصحيح للخطوات، مثل: إنشاء، دفع، تأكيد.",
         "أرسل هذا الطلب مباشرة على سجل جديد دون الخطوات السابقة.",
         "أكمل السير بالترتيب الصحيح ثم أعد إرسال الطلب مرة ثانية.",
         "أرسل الطلب نفسه عدة مرات في اللحظة نفسها.",
         "جرّبه على سجل ملغى أو منتهٍ."),
        "رد 400 أو 409 كلما كانت حالة السجل لا تسمح، وتنفيذ واحد فقط عند التكرار.",
        "تنفيذ الخطوة قبل أوانها، أو تنفيذها مرتين (دفع أو استرداد مكرر مثلاً)."),
    "authz-webhook": Check(
        OwaspCategory.A08_INTEGRITY_FAILURES, "CWE-345", "إشعار خارجي (webhook) دون تحقق ظاهر من التوقيع",
        "اختبار تزوير الإشعارات الخارجية (webhook)",
        "يستقبل المسار إشعارات من خدمة خارجية، ولا يظهر في الكود تحقق من توقيعها.",
        "سجل تجريبي غير مدفوع، ونموذج إشعار من توثيق مزود الخدمة.",
        ("أرسل إشعار نجاح مزوّراً يشير إلى السجل، دون توقيع.",
         "أعد الإرسال بتوقيع خاطئ.",
         "أعد إرسال إشعار حقيقي سبق استقباله."),
        "رفض الإشعارات غير الموقعة، وعدم تنفيذ الإشعار المكرر مرتين.",
        "تغيّر حالة السجل إلى مدفوع أو مكتمل بسبب إشعار مزوّر.", account=""),
}


@dataclass
class Hit:
    check: str
    severity: Severity  # INFO: a check is visible, test it
    detail: str = ""


def assess(route: Route) -> List[Hit]:
    """What to look at on one route."""
    raw, words = _words(route.path)
    action = route.method == "ACTION"
    if action:  # its name says little, the file it is in more: app/admin/actions.ts
        words |= _words(route.file.rsplit(".", 1)[0])[1]
    if _LIBRARY.search(route.path):
        return []
    changes = not _READS.match(route.path) if action else route.method != "GET"
    handler, before = route.handler, route.middleware
    if _is_auth(handler) and (not handler.body or _PASSES_ON.search(handler.body)):
        # app.get('/x', isLoggedIn) alone: what answers is added elsewhere, e.g. by a library.
        before, handler = [*before, handler], Call("")
    behind = "\n".join(c.body for c in before)

    if any(_DENY_ALL.search(c.name) for c in [*before, handler]):
        return []  # closed for everyone
    if raw & _WEBHOOK:
        if not changes:
            return []
        signed = _SIGNATURE.search(handler.body + behind + " ".join(c.name for c in before))
        return [Hit("authz-webhook", Severity.INFO if signed else Severity.MEDIUM)]

    facts = route.facts
    role = any(map(_is_role, before)) or bool(handler.checks_role) or handler.checks_role is None and bool(_ROLE.search(handler.body) and _REFUSES.search(handler.body)
                                              and _USER.search(handler.body))
    # Names under which middleware hands the user on: req.member = ..., req.body.UserId = ...
    given = set(re.findall(r"\breq(?:uest)?\.(?:body\.|query\.|params\.)?(\w+)\s*=(?!=)", behind)) - {"body", "query", "params"}
    knows_user = facts.uses_identity if facts else bool(_USER.search(handler.body)) or any(
        re.search(rf"\breq(?:uest)?\.(?:\w+\.)?{re.escape(name)}\b", handler.body) for name in given)
    auth = role or knows_user or any(map(_is_auth, before)) or (
        bool(_REFUSES_ANONYMOUS.search(handler.body)) if handler.checks_login is None else handler.checks_login)
    admin = bool(words & _ADMIN)
    public = bool(raw & _PUBLIC or action and _PUBLIC_ACTION.match(route.path)) and not admin
    fields = facts.fields if facts else _body_fields(handler.body)
    hits: List[Hit] = []

    if not auth and not public and (changes or admin or words & _SENSITIVE):
        severity = Severity.HIGH if admin else Severity.MEDIUM if changes else Severity.LOW
        hits.append(Hit("authz-missing-auth", severity))
    elif auth and admin:
        hits.append(Hit("authz-privilege", Severity.INFO if role else Severity.MEDIUM))
    elif auth and not role and not public:
        ids = list(facts.ids) if facts else [p for p in re.findall(r":(\w+)", route.path) if _ID_PARAM.search(p)]
        ids += [] if facts else sorted(f for f in fields - given if _OWNER_FIELD.match(f))
        if ids:
            unseen = not handler.body
            hits.append(Hit("authz-idor", Severity.INFO if knows_user or unseen else Severity.MEDIUM,
                            f"المعرّفات في الطلب: {', '.join(dict.fromkeys(ids))}."
                            + (" لم يُعثر على كود المسار، فلا يُعرف إن كان فيه تحقق." if unseen else "")))

    saves_all = facts.saves_whole_input if facts else _WHOLE_BODY.search(handler.body)
    if changes and not admin and saves_all and (
            words & {"user", "account", "profile", "member", "customer", "me"} or raw & {"register", "signup"}):
        validated = any(_VALIDATES.search(c.name) for c in before)
        hits.append(Hit("authz-role-field", Severity.LOW if validated else Severity.MEDIUM))
    if changes and not role and not admin:
        money = sorted(f for f in fields if _MONEY_FIELD.match(f))
        if money:
            hits.append(Hit("authz-price", Severity.MEDIUM, f"الحقول: {', '.join(money)}."))
        if words & _ACTIONS and not public:
            unchecked = handler.body and not _STATE.search(handler.body + behind)
            hits.append(Hit("authz-workflow", Severity.LOW if unchecked else Severity.INFO))
    return hits


# ---- module ---------------------------------------------------------------------

class AuthzModule(Module):
    name = "authz"
    supported_types = (TargetType.WEB,)

    def run(self, target: Target, scope: Scope) -> List[Finding]:
        if not target.code_path:
            return [self._gap(target, "AUTHZ skipped: no code_path",
                              f"Target {target.name!r} has no `code_path` in scope.yaml. "
                              "Routes are read from the source code.")]
        if not Path(target.code_path).is_dir():
            return [self._gap(target, "AUTHZ skipped: code_path not found",
                              f"code_path {target.code_path} is not a folder on this machine.")]
        found = read_routes(target.code_path)
        routes = found.routes
        gaps = [self._gap(target, "AUTHZ: part of the application not read", text,
                          # Not a coverage key: what was read still counts.
                          "tool:other-framework" if routes else None) for text in found.gaps]
        if not routes:
            return gaps or [self._gap(target, "AUTHZ: no routes found",
                                      "Express and Next.js applications are understood. Others need a manual review.")]
        findings = [*gaps, self._inventory(target, routes)]
        for route in routes:
            findings += [self._finding(target, route, hit, routes) for hit in assess(route)]
        return findings

    # ---- findings -----------------------------------------------------

    def _finding(self, target: Target, route: Route, hit: Hit, routes: Sequence[Route]) -> Finding:
        check = CHECKS[hit.check]
        is_test = hit.severity == Severity.INFO
        severity = hit.severity
        description = ["في الكود تحقق ظاهر أو لا يمكن الحكم منه، ويبقى أن يؤكده الاختبار." if is_test else
                       check.reason + " هذا اشتباه من قراءة الكود وليس ثغرة مؤكدة."]
        if hit.detail:
            description.append(hit.detail)
        if not route.mounted:
            description.append("لم يُعثر على مكان ربط هذا الراوتر بالتطبيق، فقد يكون المسار الكامل مختلفاً "
                               "وقد توجد تحققات قبله لا تظهر هنا.")
            severity = min(severity, Severity.LOW, key=lambda s: s.rank)
        if route.unsure and hit.check == "authz-missing-auth":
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
                "middleware": _guards(route.middleware),
                "confidence": "LOW" if not route.mounted or not route.handler.body else "MEDIUM",
                "test_plan": {
                    "setup": check.setup, "steps": list(check.steps),
                    "request": _request(target, route, check.account),
                    "safe": check.safe, "vulnerable": check.vulnerable,
                    "related": _related(route, routes) if hit.check == "authz-workflow" else [],
                },
            },
            tags=[hit.check, check.cwe] + ([MANUAL_TEST_TAG] if is_test else []),
        )

    def _inventory(self, target: Target, routes: Sequence[Route]) -> Finding:
        lines, open_routes = [], 0
        for r in sorted(routes, key=lambda r: (r.path, r.method)):
            guards = _guards(r.middleware)
            open_routes += not guards
            lines.append(f"{r.name}  [{', '.join(guards) or '-'}]  {r.file}:{r.line}")
        return Finding(
            title="خريطة المسارات", severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED,
            target=target.name, source_module=self.name,
            description=f"عدد المسارات {len(routes)}، منها {open_routes} لا تسبقها خطوة تحقق ظاهرة. "
                        "بين القوسين خطوات التحقق التي تسبق كل مسار.",
            evidence={"check_id": "authz-routes", "routes": lines}, tags=["authz-routes"])

    def _gap(self, target: Target, title: str, description: str, tag: Optional[str] = None) -> Finding:
        return Finding(
            title=title, severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED, target=target.name,
            source_module=self.name, description=description, tags=["authz", "diagnostic"] + ([tag] if tag else []))


def _guards(middleware: Iterable[Call]) -> List[str]:
    """Labels of the steps that check a login or a role."""
    return list(dict.fromkeys(c.label for c in middleware if _is_auth(c) or _is_role(c)))


def _related(route: Route, routes: Sequence[Route]) -> List[str]:
    """Other state-changing routes on the same resource: the rest of the workflow."""
    def resource(r: Route) -> Optional[str]:
        fixed = [p for p in r.path.split("/") if p and not p.startswith(":") and not re.fullmatch(r"api|rest|v\d+", p)]
        return fixed[0].lower() if fixed else None

    if route.method == "ACTION":
        return sorted({r.name for r in routes if r is not route and r.method == "ACTION" and r.file == route.file})[:15]
    return sorted({r.name for r in routes
                   if r is not route and r.method != "ACTION" and r.method != "GET" and resource(r) == resource(route)})[:15]


def _request(target: Target, route: Route, account: str) -> str:
    if route.method == "ACTION":
        # The id of an action is generated at build time, so there is no fixed request.
        login = f"كوكيز الحساب {account}" if account else "دون كوكيز"
        return (f"{route.path}: شغّلها من الصفحة، ثم من أدوات المطور (Network) انسخ الطلب بخيار Copy as cURL، "
                f"وأعد إرساله {login} بعد تغيير القيم.")
    base = target.urls[0].rstrip("/") if target.urls else "BASE_URL"
    path = re.sub(r":(\w+)(?:\([^)]*\))?[?*]?", lambda m: f"{m.group(1).upper()}_OF_USER_A", route.path)
    curl = "curl.exe" if os.name == "nt" else "curl"  # "curl" is another command in PowerShell
    method = "POST" if route.method == "ALL" else route.method
    login = f' -H "Authorization: Bearer {account}"' if account else ""
    return f'{curl} -i -X {method} "{base}{path}"{login}'
