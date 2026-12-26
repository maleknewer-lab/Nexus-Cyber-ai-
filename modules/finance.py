"""
Checks for code that moves money: wallets, transfers, payments, refunds.

A general scanner sees nothing wrong with a transfer that accepts -100, or with a
withdrawal that pays twice when it is sent twice. This module finds the routes that
move money (:mod:`modules.routes`), follows each into the services it calls, and
looks for the safeguards such code needs:

* amount: is zero, a negative or an enormous value refused;
* balance: is it checked before a debit, and can two requests at once both pass;
* transaction: do all writes succeed or fail together, is there a ledger entry;
* repetition: does the same request twice move the money once;
* ownership: may the user take money from the account named in the request.

Results have the same two kinds as in :mod:`modules.authz`: a *suspicion*, or a
*test* where a safeguard is visible. Each comes with a manual test plan. The module
only reads source code; nothing is sent to the application.

What a language calls a balance update is in one function per language, see
``READ_MONEY``; the judgement here is the same for all.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from core.finding import Finding, OwaspCategory, Severity
from core.scope import Target
from modules.money_js import AMOUNT_FIELD, Money, Spot, read_money
from modules.route_checks import (
    Access, Check, Hit, RouteModule, body_fields, changes_data, guards_of, read_access, words_of)
from modules.routes import Route

#: Framework of a route -> how its code is read.
READ_MONEY: Dict[str, Callable[..., Money]] = {"Express": read_money, "Next.js": read_money}

# ---- vocabulary ------------------------------------------------------------

_MONEY = {"withdraw", "withdrawal", "deposit", "topup", "payout", "refund", "pay", "payment", "charge", "checkout",
          "redeem", "wallet", "balance", "purchase", "debit", "cashout"}
# Also says something else (airport transfer, film credits): needs an amount in the request.
_MAYBE_MONEY = {"transfer", "credit", "send", "transaction", "order", "invoice", "voucher", "coupon"}
_REFUND = {"refund", "chargeback"}
_WEBHOOK = {"webhook", "webhooks", "ipn"}

_I = re.IGNORECASE
_SOURCE = re.compile(
    r"^(?:from|source|src|sender|debit|debtor|payer)_?(?:account|wallet|user|card|iban)?_?(?:id|number|no)?$|"
    r"^(?:account|wallet|card|user|owner|customer|iban)_?(?:id|number|no)?$", _I)
# Money goes back to whoever owns the payment.
_PAYMENT_ID = re.compile(r"^(?:payment|transaction|order|booking|invoice|charge|subscription|payment_?intent)_?id$", _I)
_PATH_ID = re.compile(r"(?:^|_)id$|Id$|ID$|uuid|number$|ref$|reference|iban", 0)

# ---- the tests ----------------------------------------------------------------

_A01, _A04, _A09 = (OwaspCategory.A01_BROKEN_ACCESS_CONTROL, OwaspCategory.A04_INSECURE_DESIGN,
                    OwaspCategory.A09_LOGGING_FAILURES)

CHECKS: Dict[str, Check] = {
    "finance-amount": Check(
        _A04, "CWE-1284", "مبلغ يُقبل دون رفض ظاهر للصفر والقيم السالبة", "اختبار القيم غير الصالحة للمبلغ",
        "يأتي المبلغ من الطلب، ولا يظهر في الكود ما يرفض الصفر أو القيم السالبة. تحويل مبلغ سالب قد يسحب المال "
        "من حساب المستلم بدلاً من إرساله.",
        "حسابان تجريبيان برصيد معروف، وسجّل الرصيدين قبل البدء.",
        ("أرسل العملية بمبلغ -100، ثم 0، ثم 0.001.",
         "جرّب قيماً ليست أرقاماً عادية: \"100\" كنص، و\"1e9\"، وnull، ومصفوفة [100].",
         "جرّب عملة مختلفة إن كان الطلب يحمل حقل عملة.",
         "قارن الرصيدين وسجل العمليات بما سجّلته في البداية."),
        "رد 400 أو 422 لكل قيمة غير صالحة، دون أي تغيير في الأرصدة.",
        "زيادة رصيد المرسل، أو نقص رصيد المستلم، أو تسجيل عملية بمبلغ صفر أو سالب.",
        body='{"amount": -100}'),
    "finance-limit": Check(
        _A04, "CWE-770", "عملية مالية دون حد أقصى ظاهر للمبلغ", "",
        "يأتي المبلغ من الطلب، ولا يظهر في الكود حد أقصى للعملية أو لليوم.",
        "حساب تجريبي برصيد كبير.",
        ("أرسل العملية بمبلغ أكبر من الحد المسموح في سياسة التطبيق.",
         "في الاسترداد: اطلب مبلغاً أكبر مما دُفع، ثم عدة استردادات جزئية مجموعها أكبر منه.",
         "قسّم مبلغاً كبيراً على عمليات صغيرة متتالية وتحقق من الحد اليومي."),
        "رفض ما يتجاوز الحد، وألا يزيد مجموع الاسترداد على المبلغ المدفوع.",
        "تنفيذ مبلغ يتجاوز الحد، أو استرداد أكثر مما دُفع.", body='{"amount": 999999999}'),
    "finance-overdraft": Check(
        _A04, "CWE-840", "خصم من الرصيد دون تحقق ظاهر من كفايته", "",
        "يُخصم مبلغ من الرصيد، ولا يظهر في الكود مقارنة بين الرصيد والمبلغ.",
        "حساب تجريبي برصيد صغير، مثلاً 10.",
        ("اطلب عملية بمبلغ أكبر من الرصيد بقليل، مثلاً 10.01.",
         "اطلب عملية بكامل الرصيد ثم كررها.",
         "اقرأ الرصيد بعد كل محاولة."),
        "رفض العملية، والرصيد لا ينزل تحت الصفر أبداً.",
        "رصيد سالب، أو تنفيذ عملية لا يغطيها الرصيد.", body='{"amount": 10.01}'),
    "finance-race": Check(
        _A04, "CWE-362", "تعديل رصيد معرّض لتزامن الطلبات (race condition)", "اختبار الطلبات المتزامنة على الرصيد",
        "بين قراءة الرصيد وكتابته فترة يستطيع فيها طلب ثانٍ أن يقرأ الرصيد القديم نفسه، فيُصرف المبلغ مرتين. "
        "المعاملة (transaction) وحدها لا تمنع ذلك في مستوى العزل الافتراضي لأغلب قواعد البيانات.",
        "حساب تجريبي رصيده يكفي لعملية واحدة فقط، على نسخة محلية بقاعدة البيانات نفسها المستخدمة في الإنتاج.",
        ("جهّز 20 طلباً متطابقاً، كل منها بكامل الرصيد.",
         "أرسلها في اللحظة نفسها، مثلاً بأداة Turbo Intruder أو بأمر xargs -P 20.",
         "عدّ العمليات الناجحة واقرأ الرصيد النهائي.",
         "كرر التجربة بتحويلين متعاكسين بين حسابين، ثم بتحويل من الحساب إلى نفسه."),
        "نجاح عملية واحدة فقط، ومجموع الأرصدة قبل التجربة وبعدها متساوٍ.",
        "نجاح أكثر من عملية، أو رصيد سالب، أو تغيّر مجموع الأرصدة.", before_counts=False),
    "finance-atomicity": Check(
        _A04, "CWE-460", "عدة عمليات كتابة مالية خارج معاملة واحدة (transaction)", "",
        "ينفّذ المسار أكثر من كتابة في قاعدة البيانات، ولا يظهر ما يجمعها في معاملة واحدة. إن توقف الخادم بينها "
        "يُخصم المبلغ دون أن يصل، أو تُسجَّل عملية لم تحدث.",
        "نسخة محلية من التطبيق وقاعدة البيانات، ورصيد معروف.",
        ("أضف مؤقتاً throw new Error('test') بين الكتابة الأولى والثانية في النسخة المحلية.",
         "نفّذ العملية مرة واحدة.",
         "قارن الأرصدة وسجل العمليات بما كانت عليه.",
         "احذف السطر المضاف."),
        "لا يتغير شيء في قاعدة البيانات عند حدوث الخطأ.",
        "بقاء الكتابة الأولى دون الثانية.", before_counts=False),
    "finance-idempotency": Check(
        _A04, "CWE-837", "عملية مالية قد تُنفَّذ مرتين عند تكرار الطلب", "اختبار تكرار الطلب المالي",
        "لا يظهر في الكود مفتاح يميّز الطلب المكرر (idempotency key) ولا فحص لحالة العملية. ضغطة مزدوجة أو إعادة "
        "إرسال بسبب ضعف الشبكة قد تحرّك المال مرتين.",
        "حساب تجريبي برصيد يكفي لعمليتين، وبيئة دفع تجريبية (sandbox).",
        ("نفّذ العملية مرة واحدة وانسخ الطلب كما هو.",
         "أعد إرسال الطلب نفسه، بمفتاح التكرار نفسه إن وُجد.",
         "أرسله مرتين في اللحظة نفسها.",
         "أعد إرساله بالمفتاح نفسه ومبلغ مختلف."),
        "حركة مالية واحدة فقط، ويعيد التكرار نتيجة العملية الأولى أو يُرفض.",
        "حركتان ماليتان لطلب واحد."),
    "finance-owner": Check(
        _A01, "CWE-639", "تحريك أموال من حساب يحدده الطلب دون تحقق ظاهر من المالك",
        "اختبار تحريك أموال مستخدم آخر",
        "يحدد الطلب الحساب أو العملية بمعرّف، ولا يظهر في الكود ربط بينه وبين المستخدم الحالي.",
        "حسابان: المستخدم أ وله رصيد، والمستخدم ب.",
        ("سجّل الدخول بحساب أ وخذ معرّف محفظته أو عمليته.",
         "أرسل الطلب بتوكن المستخدم ب مع معرّف المستخدم أ.",
         "أعد الإرسال دون أي توكن.",
         "تحقق من رصيد أ وسجل عملياته."),
        "رد 403 أو 404، ورصيد المستخدم أ كما هو.",
        "تغيّر رصيد المستخدم أ، أو ظهور عملية في سجله."),
    "finance-ledger": Check(
        _A09, "CWE-778", "تغيير رصيد دون سجل ظاهر للحركة", "",
        "يتغير الرصيد، ولا يظهر في الكود حفظ لسجل الحركة. دون سجل لا يمكن اكتشاف الخطأ أو التلاعب ولا إثبات ما حدث.",
        "حساب تجريبي برصيد معروف.",
        ("نفّذ العملية مرة واحدة.",
         "ابحث في قاعدة البيانات عن سجل يحمل المبلغ والطرفين والوقت ومنفّذ العملية.",
         "احسب الرصيد من مجموع السجلات وقارنه بالرصيد المحفوظ."),
        "لكل تغيير في الرصيد سجل واحد، والمجموع يساوي الرصيد.",
        "تغيّر الرصيد دون سجل، أو اختلاف المجموع عنه.", before_counts=False),
}


# ---- judging a route ------------------------------------------------------------

def _inputs(route: Route, access: Access) -> Set[str]:
    if route.facts:
        return set(route.facts.fields)
    code = access.handler.body
    fields = body_fields(code) - access.given
    # const { amount } = schema.parse(req.body);  const body = req.body; body.amount
    for group in re.findall(r"\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*[^;\n{}]*\breq(?:uest)?\.body\b", code):
        fields |= {re.split(r"[:=]", part)[0].strip() for part in group.split(",")}
    for name in re.findall(r"\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*[^;\n{}]*\breq(?:uest)?\.body\s*\)?\s*[;\n]", code):
        fields |= set(re.findall(rf"(?<![\w$.]){re.escape(name)}(?:\.(?:data|value))?\??\.(\w+)\b(?!\s*\()", code))
    return {f for f in fields if f and f not in ("data", "value", "success", "error")}


def study(route: Route) -> Optional[Tuple[Money, Access, Set[str]]]:
    """What a route does with money; None if it moves none."""
    if not changes_data(route) or route.framework not in READ_MONEY:
        return None
    access = read_access(route)
    fields = _inputs(route, access)
    amounts = {f for f in fields if AMOUNT_FIELD.match(f)}
    money = READ_MONEY[route.framework](route.trace(), access.behind, amounts)
    if not money.moves:
        words = words_of(route.path)[1] | {"topup" for part in route.path.split("/") if part.lower() == "top-up"}
        named = words & _MONEY or amounts and words & _MAYBE_MONEY
        # Without an amount, the name alone says little: what it writes must be about money.
        if not named or not (amounts or money.writes_money or not access.handler.body):
            return None
    return money, access, amounts


def assess(route: Route) -> List[Hit]:
    """What to look at on one route."""
    found = study(route)
    if found is None:
        return []
    money, access, amounts = found
    words = words_of(route.path)
    webhook = bool(words[0] & _WEBHOOK)
    refund = bool(words[1] & _REFUND)
    unseen = not access.handler.body
    hits: List[Hit] = []

    def hit(check: str, severity: Severity, detail: str = "", spot: Optional[Spot] = None) -> None:
        evidence = {"seen_in": spot.where, "code": spot.code} if spot else {}
        body = CHECKS[check].body.replace("amount", min(amounts, default="amount"))
        hits.append(Hit(check, severity, detail, evidence, body))

    if unseen:
        note = "لم يُعثر على كود المسار، فلا يُعرف ما فيه من تحقق."
        hit("finance-amount", Severity.INFO, note)
        hit("finance-idempotency", Severity.INFO, note)
        return hits

    # A payment service sends the amounts of a webhook; its signature is a check of authz.
    if amounts and not webhook:
        names = f"الحقول: {', '.join(sorted(amounts))}."
        spot = money.balance_write or money.provider
        if not money.has_floor:
            hit("finance-amount", Severity.HIGH if money.balance_write else Severity.MEDIUM, names, spot)
        else:
            hit("finance-amount", Severity.INFO, names)
        if money.moves and not money.has_ceiling and not (money.debit and money.compared):
            hit("finance-limit", Severity.MEDIUM if refund else Severity.LOW, names, spot)

    if money.debit and not money.compared:
        hit("finance-overdraft", Severity.HIGH, spot=money.debit)
    if money.lost_update and not money.lock:
        hit("finance-race", Severity.HIGH,
            "يُقرأ الرصيد ثم يُحسب في الكود ثم يُكتب، دون قفل للسجل." +
            (" توجد معاملة (transaction)، لكنها لا تكفي وحدها." if money.transaction else ""), money.lost_update)
    elif money.debit and money.compared and not (money.covered or money.lock):
        hit("finance-race", Severity.MEDIUM,
            "الخصم نفسه يتم في خطوة واحدة، لكن كفاية الرصيد تُفحص قبله في خطوة منفصلة.", money.debit)
    elif money.balance_write:
        hit("finance-race", Severity.INFO, spot=money.balance_write)

    if money.writes > 1 and not money.transaction:
        severity = (Severity.HIGH if money.balance_writes > 1 else
                    Severity.MEDIUM if money.balance_write else Severity.LOW)
        hit("finance-atomicity", severity, f"عدد عمليات الكتابة الظاهرة: {money.writes}.",
            money.balance_write or money.provider)

    severity = (Severity.INFO if money.once or money.state else Severity.MEDIUM if money.moves else Severity.LOW)
    hit("finance-idempotency", severity,
        "يفحص الكود حالة العملية، ولا يظهر مفتاح يميّز الطلب المكرر." if money.state and not money.once else "",
        money.provider or money.balance_write)

    if money.moves and not webhook and not access.role:
        ids = [p for p in re.findall(r":(\w+)", route.path) if _PATH_ID.search(p)]
        ids += sorted(f for f in _inputs(route, access) if f not in ids and (
            _SOURCE.match(f) or refund and _PAYMENT_ID.match(f)))
        if ids:
            detail = f"المعرّفات في الطلب: {', '.join(ids)}."
            if not access.login:
                detail += " ولا يظهر أيضاً تحقق من تسجيل الدخول."
            hit("finance-owner", Severity.INFO if access.knows_user else Severity.HIGH, detail,
                money.debit or money.balance_write or money.provider)

    if money.balance_write and not money.ledger:
        hit("finance-ledger", Severity.LOW, spot=money.balance_write)
    return hits


# ---- module ---------------------------------------------------------------------

class FinanceModule(RouteModule):
    name = "finance"
    checks = CHECKS

    def assess(self, route: Route) -> List[Hit]:
        return assess(route)

    def inventory(self, target: Target, routes: Sequence[Route]) -> List[Finding]:
        lines = []
        for r in sorted(routes, key=lambda r: (r.path, r.method)):
            found = study(r)
            if found is None:
                continue
            money, access, _ = found
            does = [text for text, seen in (("balance", money.balance_write), ("payment service", money.provider)) if seen]
            has = [text for text, seen in (
                ("transaction", money.transaction), ("lock", money.lock), ("conditional update", money.covered),
                ("idempotency", money.once), ("state", money.state), ("ledger", money.ledger)) if seen]
            lines.append(f"{r.name}  [{', '.join(guards_of(r.middleware)) or '-'}]  "
                         f"{' + '.join(does) or 'by name'}  ({', '.join(has) or '-'})  {r.file}:{r.line}")
        unread = sorted({r.framework for r in routes} - set(READ_MONEY))
        gaps = [self._gap(target, "FINANCE: part of the application not read",
                          f"{', '.join(unread)}: money handling in this language is not supported yet, needs a manual review.",
                          "tool:other-framework")] if unread else []
        return [*gaps, Finding(
            title="خريطة المسارات المالية", severity=Severity.INFO, owasp_category=OwaspCategory.UNMAPPED,
            target=target.name, source_module=self.name,
            description=(f"عدد المسارات التي تحرّك أموالاً {len(lines)} من أصل {len(routes)}. بين القوسين المربعين خطوات "
                         "التحقق قبل المسار، وبين الهلالين الضمانات الظاهرة في الكود." if lines else
                         f"لم يُعثر على مسار يحرّك أموالاً بين {len(routes)} مساراً."),
            evidence={"check_id": "finance-routes", "routes": lines}, tags=["finance-routes"])]
