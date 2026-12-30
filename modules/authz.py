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

import re
from typing import Dict, List, Sequence, Set

from core.finding import Finding, OwaspCategory, Severity
from core.scope import Target
from modules.app_facts import App, read_app
from modules.business_js import skippable_payment, unchecked_quantity
from modules.finance import study
from modules.route_checks import (
    MANUAL_TEST_TAG, Check, Hit, RouteModule, body_fields, changes_data, guards_of, read_access, words_of)
from modules.routes import Call, Route

__all__ = ["CHECKS", "MANUAL_TEST_TAG", "AuthzModule", "assess"]

# ---- vocabulary ------------------------------------------------------------

_ADMIN = {"admin", "administrator", "superadmin", "superuser", "backoffice", "staff", "internal", "manage",
          "management", "moderator", "role", "permission", "impersonate", "audit", "debug"}
_SENSITIVE = {"user", "account", "profile", "customer", "client", "member", "employee", "tenant", "company",
              "payment", "invoice", "billing", "order", "booking", "reservation", "subscription", "transaction",
              "wallet", "card", "refund", "payout", "report", "export", "backup", "document", "upload", "message",
              "address", "vehicle", "setting", "config", "log", "key", "secret", "token", "metric", "metrics", "actuator"}
# Meant to work without a login. Compared with the words as written: "contact" is
# a form, "contacts" is data.
_PUBLIC = {"login", "signin", "signup", "register", "registration", "logout", "signout", "forgot", "reset",
           "refresh", "csrf", "captcha", "health", "healthz", "ping", "contact", "newsletter", "oauth", "callback",
           "search", "public", "feedback", "feedbacks"}
_ACTIONS = {"approve", "confirm", "pay", "payment", "checkout", "refund", "cancel", "complete", "finish",
            "activate", "publish", "transfer", "withdraw", "redeem", "coupon", "voucher", "checkin", "submit",
            "release", "accept", "reject", "ship", "deliver", "extend", "renew", "upgrade", "subscribe"}
_WEBHOOK = {"webhook", "webhooks", "ipn"}

_I = re.IGNORECASE
_ID_PARAM = re.compile(r"(?:^|_)id$|Id$|ID$|uuid|guid|number$|code$|ref$|reference|plate|email|username", 0)
_OWNER_FIELD = re.compile(r"^(?:user|owner|account|customer|client|member|company|tenant)_?id$", _I)
_MONEY_FIELD = re.compile(r"^(?:unit|total|final|sub)?_?(?:price|amount|total|cost|fee|discount)$", _I)

# /api/auth/[...nextauth] belongs to Auth.js; tRPC checks each operation (reported as a gap).
_LIBRARY = re.compile(r"/auth/:\w+\*|/trpc/:")
_FILE = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|webmanifest)$", re.IGNORECASE)
_PUBLIC_ACTION = re.compile(
    r"(?:handle|do|submit|send)?_?(?:sign_?(?:in|up|out)|log_?(?:in|out)|register|forgot|reset_?password|authenticate|"
    r"contact|magic_?link|newsletter)", _I)
# Works with a one-time link instead of a login, wherever the file is.
_TOKEN_ACTION = re.compile(r"(?:(?:re)?set|change|choose)_?password_?(?:with|by|from|via)_?(?:token|link|code)", _I)
_SIGNS_OUT = re.compile(r"\b(?:sign|log)_?out\s*\(", _I)
_OTHER_CALL = re.compile(r"\b(?:db|prisma|tx|\w*client|\w*repository)\.|\.(?:create|update|upsert|delete|insert|save|remove)\w*\s*\(", _I)
_DENY_ALL = re.compile(r"(?:^|\.)(?:deny|forbid|block)_?(?:all|access)?$", _I)

_SIGNATURE = re.compile(r"signature|hmac|constructEvent|timingSafeEqual|verifyWebhook", _I)
_STATE = re.compile(r"status(?!\s*\()|\bstate\b|stage|\bis?_?paid|expire|\bused|approved|completed|cancel+ed|confirmed", _I)
_WHOLE_BODY = re.compile(r"(?:[(,]|\.\.\.|\b(?:data|\$set)\s*:)\s*req\.body\s*[,)}]")
_VALIDATES = re.compile(r"valid|schema|joi|zod|celebrate|dto|sanitize", _I)

# Guessing a password or a code: the route must count the attempts.
_GUESSED = {"login", "signin", "otp", "mfa", "totp", "2fa", "pin", "forgot", "reset"}
_SIGNS_IN = re.compile(r"(?:handle|do|submit)?_?(?:sign_?in|log_?in|authenticate)(?:_?with_?(?:password|credentials|otp|code))?$", _I)
_COMPARES_SECRET = re.compile(r"pass(?:word|wd|code)|\botp\b|\btotp|\bpin\b|verification_?code|bcrypt|argon2", _I)
_SLOWS_DOWN = re.compile(r"limit(?:er|s|ing)?\b|rate_?limit|throttl|slow_?down|brute|captcha|turnstile|attempts?\b|lock(?:ed)?_?(?:out|until|account)|"
                         r"too_?many|\b429\b", _I)

# A cookie says who is asking. A header with a token does not count: other sites cannot set it.
_BY_COOKIE = re.compile(
    r"\.(?:signed)?cookies?\b\??(?:\.|\[\s*['\"])\w*(?:tok|sess|sid|auth|jwt|user|login)|"
    r"\breq(?:uest)?\.session\??\.\w*(?:user|uid|account|passport|auth|logged|member|customer|admin)", _I)
_CSRF_CHECK = re.compile(
    r"\b\w*(?:csrf|xsrf)\w*(?:token|protection|check|guard|validate)\w*|(?:token|protection|check|guard|validate|verify)_?(?:csrf|xsrf)|"
    r"x-(?:csrf|xsrf)|\bcsrf\s*\(|\bif\s*\([^;{}]*\b(?:origin|referer|referrer|sec-fetch-site)\b", _I)
_DB_WRITE = re.compile(r"\.(?:create|update\w*|delete\w*|destroy|insert\w*|upsert|save|remove)\s*\(")
_WANTS_JSON = re.compile(r"application/json|\.is\(\s*['\"]json")
_CHANGE_WORDS = {"delete", "remove", "cancel", "confirm", "approve", "activate", "deactivate", "disable", "enable", "toggle",
                 "revoke", "unlink", "destroy", "transfer", "pay", "accept", "reject", "update"}

# ---- the tests ----------------------------------------------------------------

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
        "رد ناجح، أو بيانات في الرد، أو تغيّر في قاعدة البيانات.", account="", needs_login=True),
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
        "تنفيذ الخطوة قبل أوانها، أو تنفيذها مرتين (دفع أو استرداد مكرر مثلاً).", related=True),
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
    "authz-csrf": Check(
        _A01, "CWE-352", "طلب يغيّر البيانات ويمكن إرساله من موقع آخر (CSRF)", "",
        "يعرف المسار المستخدم من ملف الارتباط (cookie) وحده، ولا يظهر في الكود رمز CSRF ولا فحص لترويسة Origin "
        "ولا قيد SameSite. يرسل المتصفح ملف الارتباط تلقائياً، فتستطيع صفحة في موقع آخر تنفيذ الطلب باسم المستخدم.",
        "حساب عادي مسجّل الدخول في المتصفح على نسخة محلية.",
        ("أنشئ ملف HTML محلياً فيه نموذج form يرسل الحقول نفسها إلى هذا المسار، واجعله من نوع application/x-www-form-urlencoded.",
         "قدّم الملف من عنوان مختلف: استخدم localhost للتطبيق و127.0.0.1 بمنفذ آخر لصفحة الهجوم.",
         "سجّل الدخول إلى التطبيق ثم افتح الملف في المتصفح نفسه وأرسل النموذج.",
         "كرر التجربة في Firefox أو Safari: يفرض Chrome القيد SameSite=Lax تلقائياً وقد يخفي المشكلة.",
         "اقرأ البيانات من جديد: هل تغيّرت؟"),
        "رد 403 أو تحويل إلى صفحة الدخول، دون أي تغيير في البيانات.",
        "تنفيذ التغيير رغم أن الطلب جاء من موقع آخر.", account="TOKEN_NORMAL_USER"),
    "authz-rate-limit": Check(
        OwaspCategory.A07_AUTH_FAILURES, "CWE-307", "تجربة كلمات المرور أو الرموز دون حد ظاهر للمحاولات", "",
        "يقارن المسار كلمة مرور أو رمزاً، ولا يظهر في الكود ما يحدّ عدد المحاولات. إن كان الحد في خادم وسيط مثل nginx "
        "أو Cloudflare فهذا الاشتباه لا ينطبق.",
        "حساب تجريبي واحد.",
        ("أرسل 50 محاولة خاطئة متتالية على الحساب نفسه خلال دقيقة، على نسخة محلية.",
         "سجّل رقم المحاولة التي يتغير عندها الرد.",
         "أعد التجربة مع تغيير الترويسة X-Forwarded-For في كل طلب.",
         "أرسل بعدها كلمة المرور الصحيحة."),
        "رد 429 أو قفل مؤقت بعد عدد قليل من المحاولات، ولا يتجاوزه تغيير الترويسة.",
        "قبول المحاولات كلها دون إبطاء أو منع.", account=""),
    "authz-quantity": Check(
        _A04, "CWE-1284", "كمية تأتي من الطلب دون رفض ظاهر للقيم السالبة", "",
        "يقرأ الخادم كمية من الطلب، ولا يظهر في الكود ما يرفض الصفر أو القيم السالبة. الكمية السالبة تجعل المجموع سالباً: "
        "يُضاف المبلغ إلى رصيد المشتري أو يُخصم من سعر بقية الطلب.",
        "حساب عادي وسلة أو طلب تجريبي.",
        ("أرسل الطلب بكمية -100، ثم 0، ثم 0.5، ثم \"1\" كنص.",
         "أكمل العملية حتى خطوة الدفع.",
         "قارن المجموع والمخزون والرصيد بما كانت عليه."),
        "رد 400 لكل كمية ليست عدداً صحيحاً موجباً.",
        "قبول الكمية، أو مجموع سالب، أو زيادة في الرصيد أو المخزون.", body='{"quantity": -100}'),
    "authz-payment-skip": Check(
        _A04, "CWE-841", "تخطي الدفع بإرسال طريقة دفع غير معروفة", "",
        "يختار الطلب طريقة الدفع، ويفحص الكود قيماً محددة فقط ثم يكمل. أي قيمة أخرى لا تدخل في أي فرع، فتُنفَّذ الخطوة "
        "التالية دون دفع.",
        "حساب عادي دون رصيد ودون بطاقة.",
        ("نفّذ العملية مرة واحدة بطريقة دفع صحيحة وانسخ الطلب.",
         "أعد الطلب بعد تغيير طريقة الدفع إلى قيمة غير معروفة مثل none.",
         "أعد الطلب بعد حذف الحقل كاملاً.",
         "تحقق: هل فُعّلت الخدمة أو سُجّل الطلب مدفوعاً؟"),
        "رد 400 لكل طريقة دفع غير معروفة، دون تفعيل أي شيء.",
        "تفعيل الخدمة أو تسجيل الطلب دون أي دفع.", body='{"paymentMode": "none"}'),
}


def assess(route: Route, app: App = App()) -> List[Hit]:
    """What to look at on one route of ``app``."""
    raw, words = words_of(route.path)
    action = route.method == "ACTION"
    if action:  # its name says little, the file it is in more: app/admin/actions.ts
        words |= words_of(route.file.rsplit(".", 1)[0])[1]
    if _LIBRARY.search(route.path) or route.method == "GET" and _FILE.search(route.path):
        return []
    changes = changes_data(route)
    access = read_access(route)
    handler, before, behind = access.handler, access.before, access.behind

    if any(_DENY_ALL.search(c.name) for c in [*before, handler]):
        return []  # closed for everyone
    if raw & _WEBHOOK:
        if not changes:
            return []
        signed = _SIGNATURE.search(handler.body + behind + " ".join(c.name for c in before))
        return [Hit("authz-webhook", Severity.INFO if signed else Severity.MEDIUM)]

    facts = route.facts
    role, knows_user, auth, given = access.role, access.knows_user, access.login, access.given
    admin = bool(words & _ADMIN)
    public = bool(raw & _PUBLIC or action and _PUBLIC_ACTION.match(route.path)) and not admin
    if action and (_TOKEN_ACTION.match(route.path)
                   or _SIGNS_OUT.search(handler.body) and not _OTHER_CALL.search(handler.body)):
        admin, public = False, True
    fields = facts.fields if facts else body_fields(handler.body)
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
        hits += _business(route, handler.body, behind, fields)
    if handler.body:
        # Signing in is no action on behalf of the user; signing somebody out does little.
        if not public and _forgeable(route, handler.body, behind, before, words, app):
            hits.append(Hit("authz-csrf", Severity.MEDIUM))
        if changes and _guessable(route, raw, action, handler.body, behind, before):
            hits.append(Hit("authz-rate-limit", Severity.LOW))
    return hits


def _business(route: Route, code: str, behind: str, fields: Set[str]) -> List[Hit]:
    hits: List[Hit] = []
    everything = "\n".join([behind, *(s.text for s in route.trace())]) or code
    # A step before the handler may read the fields and check them.
    counted = unchecked_quantity(everything, fields | body_fields(behind))
    if counted:
        money = study(route)
        # modules.finance asks the same about the amounts it follows.
        if money is None or not set(counted) & money[2]:
            hits.append(Hit("authz-quantity", Severity.MEDIUM, f"الحقول: {', '.join(counted)}.",
                            body=f'{{"{counted[0]}": -100}}'))
    ways = skippable_payment(code)
    if ways:
        hits.append(Hit("authz-payment-skip", Severity.MEDIUM, f"طرق الدفع التي يعرفها الكود: {', '.join(ways)}."))
    return hits


def _forgeable(route: Route, code: str, behind: str, before: Sequence[Call], words: Set[str], app: App) -> bool:
    """Another website can make the browser of a user send this request."""
    # Server actions compare the Origin header themselves. PUT, PATCH and DELETE make the
    # browser ask first (CORS), so only what a form or a link can send is left.
    if route.method not in ("GET", "POST", "ALL") or app.csrf_guard:
        return False
    everything = "\n".join([behind, code])
    if not _BY_COOKIE.search(everything) or _CSRF_CHECK.search(everything) or any(
            re.search(r"csrf|xsrf|origin", c.name, _I) for c in before):
        return False
    if route.method == "GET":
        # SameSite=Lax lets a link through, so it does not help here.
        return bool(words & _CHANGE_WORDS) and any(_DB_WRITE.search(s.text) for s in route.trace())
    if _WANTS_JSON.search(code) or not app.forms and re.search(r"\breq(?:uest)?\.body\b", code):
        return False  # a form cannot send JSON
    if route.framework == "Next.js" and not app.cross_site:
        return False  # Auth.js and most session libraries for it use SameSite=Lax
    return not app.same_site


def _guessable(route: Route, raw: Set[str], action: bool, code: str, behind: str, before: Sequence[Call]) -> bool:
    last = {w.lower() for w in re.split(r"[/_-]", route.path)}
    if not (_SIGNS_IN.fullmatch(route.path) if action else (raw | last) & _GUESSED):
        return False
    everything = "\n".join([behind, code, *(s.text for s in route.trace()), *(c.text for c in before)])
    return bool(_COMPARES_SECRET.search(everything)) and not _SLOWS_DOWN.search(everything)


# ---- module ---------------------------------------------------------------------

class AuthzModule(RouteModule):
    name = "authz"
    checks = CHECKS
    _app = App()

    def prepare(self, target: Target) -> None:
        self._app = read_app(target.code_path)

    def assess(self, route: Route) -> List[Hit]:
        return assess(route, self._app)

    def inventory(self, target: Target, routes: Sequence[Route]) -> List[Finding]:
        lines, open_routes = [], 0
        for r in sorted(routes, key=lambda r: (r.path, r.method)):
            guards = guards_of(r.middleware)
            open_routes += not guards
            lines.append(f"{r.name}  [{', '.join(guards) or '-'}]  {r.file}:{r.line}")
        return [Finding(
            title="خريطة المسارات", severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED,
            target=target.name, source_module=self.name,
            description=f"عدد المسارات {len(routes)}، منها {open_routes} لا تسبقها خطوة تحقق ظاهرة. "
                        "بين القوسين خطوات التحقق التي تسبق كل مسار.",
            evidence={"check_id": "authz-routes", "routes": lines}, tags=["authz-routes"])]
