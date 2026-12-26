"""
How JavaScript and TypeScript code handles money.

:func:`read_money` looks at the code behind one route and says what it does to
balances and payments and which safeguards it has. It is the language-specific half
of :mod:`modules.finance`: another language needs a function with the same result.

It recognises the usual ways of writing this with Prisma, Sequelize, Mongoose,
TypeORM, Drizzle, Knex and plain SQL. It is a set of patterns, not a proof.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Set, Tuple

from modules.routes.base import Snippet
from modules.routes.js_source import close, mask

_I = re.IGNORECASE

# ---- what the code does --------------------------------------------------------

# A stored amount of money: balance, walletBalance, balance_cents, credits, loyaltyPoints.
_B = r"(?:\w*balance(?:_?(?:cents|minor|amount|usd|eur|sar))?|credits|funds|(?:loyalty|reward|bonus)_?points|guthaben|kontostand)\b"
_FIELD = rf"\.{_B}"
_KEY = rf"(?<![\w$.])['\"]?{_B}['\"]?\s*:"

# Read, calculate, write back. On code without strings: SQL calculates in the database.
_IN_PLACE = re.compile(rf"{_FIELD}\s*(?P<sign>[-+])=", _I)
_ASSIGNED = re.compile(rf"{_FIELD}\s*=(?!=)\s*[^;\n{{}}]*?{_B}\)*\s*(?P<sign>[-+])|"
                       rf"{_FIELD}\s*=(?!=)\s*[^;\n{{}}]*?{_B}\s*\.(?P<name>minus|sub|subtract|plus|add)\(", _I)
_WRITTEN = re.compile(rf"{_KEY}\s*[^,;\n{{}}]*?{_B}\)*\s*(?P<sign>[-+])|"
                      rf"{_KEY}\s*[^,;\n{{}}]*?{_B}\s*\.(?P<name>minus|sub|subtract|plus|add)\(", _I)
_CALCULATED = re.compile(rf"\b(?:const|let|var)\s+(?P<var>[\w$]+)\s*(?::[^=\n]+)?=\s*[^;\n]*?{_B}\)*\s*"
                         rf"(?:(?P<sign>[-+])|\.(?P<name>minus|sub|subtract|plus|add)\()", _I)
_ANSWER = re.compile(r"\bjson\s*\([^;]*$|\breturn\s*\(?\s*\{[^;]*$")
_SQL_SET = re.compile(rf"\bset\s+[^;]*?[\"`]?{_B}[\"`]?\s*=\s*(?:\$\d|\?|:\w|\$\{{|@\w)", _I)

# Calculated by the database in one step.
_ATOMIC = (
    re.compile(rf"\$inc\s*:\s*\{{[^{{}}]*?{_B}['\"]?\s*\]?\s*:\s*(?P<sign>-)?", _I),
    re.compile(rf"{_KEY}\s*\{{\s*(?P<name>increment|decrement)\b", _I),
    re.compile(rf"\.(?P<name>increment|decrement)\s*\([^;]*?\b{_B}", _I),
    re.compile(rf"\bset\s+[^;]*?{_B}[\"`]?\s*=\s*[^;=]{{0,40}}?{_B}[^;=\w]{{0,4}}(?:0\))?\s*(?P<sign>[-+])", _I),
    re.compile(rf"\b(?:literal|raw|sql)\s*(?:<[^>]*>)?\s*[(`][^;\n]*?{_B}[^;\n\w]{{0,4}}\s*(?P<sign>[-+])", _I),
)

_SERVICE = (r"\w*(?:stripe|paypal|adyen|mollie|klarna|braintree|razorpay|moyasar|hyperpay|paytabs|checkoutcom|"
            r"payment_?(?:gateway|provider|client)|psp)\w*")
_PROVIDER = re.compile(
    rf"(?<![\w$])(?:this\.)?{_SERVICE}(?!(?:\.\w+)*\.(?:customer|product|price|account|coupon|token|webhook|setupIntent|"
    r"ephemeralKey|billingPortal|paymentMethod)\w*\b)(?:\.\w+)*\.\w*(?:create|charge|capture|refund|transfer|payout|sale|pay)\w*\s*\(", _I)

_WRITE = re.compile(
    r"(?P<recv>(?:[\w$]+\??\.)*[\w$]*|\))\s*\.\s*(?:create|createMany|bulkCreate|insert\w*|update|updateOne|updateMany|"
    r"upsert|save|increment|decrement|destroy|delete|deleteOne|deleteMany|findOneAndUpdate|findByIdAndUpdate|"
    r"bulkWrite)\s*(?:<[^()]*>)?\s*\(")
_ABOUT_MONEY = re.compile(
    r"amount|balance|price|total|pa(?:y|id)|refund|order|invoice|wallet|credit|voucher|coupon|charge|debit|transfer|"
    r"withdraw|deposit|checkout|purchase|subscription|transaction|redeem", _I)
_NOT_DATABASE = re.compile(
    r"hash|hmac|cipher|cache|cookie|session|storage|\bmap|\bset$|params|headers|redis|mail|sms|notif|schema|logger|queue|"
    r"crypto|formdata", _I)
_SQL_WRITE = re.compile(r"\binsert\s+into\b|\bupdate\s+[\"`\w.${}]+\s+set\b|\bdelete\s+from\b", _I)
_LEDGER = re.compile(r"ledger|journal|transaction(?!al)s?\b|\w*(?:wallet|account|balance|credit|points)_?(?:entry|entries|history|log|movement|event)s?|"
                     r"movement|statement_?line", _I)
_LEDGER_WRITE = re.compile(r"(?:\.\s*(?:create|createMany|insert\w*|save|add|record|log|post|push)\s*\(|\binsert\s+into\b|\bnew\s)", _I)

# ---- the safeguards -------------------------------------------------------------

_TRANSACTION = re.compile(
    r"\$transaction\b|\.transaction\s*\(|(?:start|begin|with|run_?in|in)_?transaction|['\"`]\s*(?:BEGIN|START TRANSACTION)\b|"
    r"\bquery_?runner\b|@Transactional|\b(?:tx|trx)\.\w", _I)
_LOCK = re.compile(
    r"\bfor\s+(?:no\s+key\s+)?update\b|\block\s*:\s*(?!false)|\bLOCK\.\w|\.for_?update\s*\(|\.for\s*\(\s*['\"]update|"
    r"pessimistic|serializable|redlock|mutex|semaphore|(?:acquire|with|get)_?lock|advisory_(?:xact_)?lock|"
    r"\bversion\s*:\s*[\w.]+\.version\b|optimistic_?(?:lock|concurrency)|"
    # MongoDB aborts one of two transactions that write the same document.
    r"start_?session\s*\(|with_?transaction\s*\(", _I)
_COVERED = re.compile(
    rf"{_B}['\"]?\s*:\s*\{{\s*(?:\$gte?|gte?|\[\s*(?:Sequelize\.)?Op\.gte?\s*\])\s*:|"
    rf"{_B}['\"]?\s*:\s*MoreThan|\bgte?\s*\(\s*[\w.]*{_B}|\bwhere\b[^;]*?{_B}[\"`)]*\s*>=?|"
    rf"\.(?:where|andWhere)\s*\(\s*['\"]{_B}['\"]\s*,\s*['\"]>=?", _I)
_COMPARED = re.compile(
    rf"{_B}\)*\s*(?:<|>)=?(?!>)|(?<![=])(?:<|>)=?\s*(?:Number\(|BigInt\()?[\w$.?!]*{_B}|"
    rf"{_B}\s*\.(?:lt|lte|gt|gte|less\w*|greater\w*|cmp|comparedTo|isLess\w*|isGreater\w*)\s*\(|insufficient|not_?enough", _I)
_ONCE = re.compile(
    r"idempoten|dedup|\bnonce\b|on\s+conflict|on\s+duplicate\s+key|P2002|\b11000\b|SequelizeUniqueConstraint|"
    r"client_?(?:request|reference|transaction)_?id|already_?(?:processed|paid|refunded|captured|redeemed|used|handled)|"
    r"processed_?(?:event|webhook|payment|request)s?|(?:event|webhook|request)s?_?(?:log|seen|processed)|\bevent\.id\b", _I)
_STATE = re.compile(
    r"(?<!res)(?<!response)(?<!resp)\.(?:\w*status|state|is_?paid|paid|paid_?at|refunded\w*|captured\w*|used\w*|redeemed\w*)\b\s*"
    r"(?:[!=]==?|\)|&&|\|\|)|(?:\bwhere\b[^;{}]*|\b(?:findOneAndUpdate|updateOne|updateMany)\s*\(\s*)\{?[^;{}]*?"
    r"\b(?:status|state|paid_?at|refunded_?at|used_?at|redeemed_?at)\b\s*[:=]", _I)

# ---- the amount -------------------------------------------------------------------

AMOUNT_FIELD = re.compile(
    r"^(?:\w*_)?(?:amount|sum|price|total|subtotal|cost|fee|tip|credits|points|quantity|qty|discount)$|"
    r"^\w*(?:Amount|Price|Total|Cost|Fee|Credits|Points|Quantity)$|^\w*amount_?(?:cents|minor)?$")
# z.number().int() up to the next comma: a check behind it belongs to another field.
_CHAIN = r"(?:[\w$.\s]|\((?:[^()]|\([^()]*\))*\))*?"
_FLOOR = r"(?:0(?:\.\d+)?n?\b|1n?\b|[\w$.]*\bmin\w*)"


def _named(names: Set[str]) -> str:
    return r"(?<![\w$])(?:" + "|".join(sorted(map(re.escape, names), key=len, reverse=True)) + r")\b"


def _has_floor(code: str, names: Set[str]) -> bool:
    """Whether zero and negative values of one of ``names`` are refused."""
    n = _named(names)
    return bool(re.search(
        rf"{n}\)*\s*(?:<=?\s*(?:\d|[\w$.]*\bmin)|>=?\s*{_FLOOR})|{_FLOOR}\s*(?:<=?|>=?)\s*(?:Number\()?[\w$.]*{n}|"
        rf"{n}\)*\s*\.(?:lte?|lessThan\w*|isNeg\w*|isPos\w*|isLess\w*|gt|gte|greaterThan\w*|isGreater\w*)\s*\(|"
        rf"\babs\s*\([^()]*{n}|\b\w*positive\w*\s*\([^()]*{n}|"
        # zod, yup, Joi:   amount: z.number().positive()
        rf"{n}['\"]?\s*:\s*{_CHAIN}\.(?:positive|nonnegative|min|gte?|moreThan|greater)\s*\(|"
        # JSON schema, express-validator, class-validator
        rf"{n}['\"]?\s*:\s*\{{[^{{}}]*\b(?:minimum|exclusiveMinimum|min)\b|"
        rf"\(\s*['\"](?:[\w.]*\.)?{n}['\"][^;]*?\b(?:min|gt)\s*:|"
        rf"@(?:IsPositive|Min)\([^@;]*?(?:\)\s*@\w+\([^@;]*?)*\)\s*{n}", code, _I))


def _has_ceiling(code: str, names: Set[str]) -> bool:
    n = _named(names)
    return bool(re.search(
        rf"{n}\)*\s*>=?\s*(?:[2-9]|1\d|1_|[\w$.]*(?:max|limit|remaining|refundable|captured|paid|total)|[\w$]+\.\w*amount)|"
        rf"(?:max|limit)\w*\s*<=?\s*{n}|{n}['\"]?\s*:\s*{_CHAIN}\.(?:max|lte?|lessThan|less)\s*\(|"
        rf"{n}['\"]?\s*:\s*\{{[^{{}}]*\b(?:maximum|exclusiveMaximum|max)\b|\(\s*['\"](?:[\w.]*\.)?{n}['\"][^;]*?\bmax\s*:|"
        rf"@Max\([^@;]*?\)\s*{n}|(?:daily|monthly|weekly|transfer|spending|withdrawal|transaction|max\w*)_?(?:limit|amount)|"
        rf"check_?limits?\b", code, _I))


# ---- the result ---------------------------------------------------------------------

@dataclass(frozen=True)
class Spot:
    """A place in the code, for the report."""

    where: str
    code: str


@dataclass
class Money:
    """What the code behind a route does with money, and how it protects it."""

    lost_update: Optional[Spot] = None   # a balance is read, calculated and written back
    balance_write: Optional[Spot] = None
    debit: Optional[Spot] = None         # a balance goes down
    provider: Optional[Spot] = None      # a payment service is asked to move money
    balance_writes: int = 0
    writes: int = 0                      # writes to the database, balances included
    writes_money: bool = False           # one of them is about money, as its names say
    ledger: bool = False
    transaction: bool = False
    lock: bool = False
    covered: bool = False                # the write itself requires a sufficient balance
    compared: bool = False               # the balance is compared with something before
    once: bool = False                   # a request that comes twice is recognised
    state: bool = False                  # the state of the record is looked at
    has_floor: bool = False
    has_ceiling: bool = False

    @property
    def moves(self) -> bool:
        return bool(self.balance_write or self.provider)


def read_money(snippets: Sequence[Snippet], before: str, amounts: Set[str]) -> Money:
    """
    ``snippets`` is the code behind the route, ``before`` that of its middleware, and
    ``amounts`` the names of the amounts in the request.
    """
    money = Money()
    for s in snippets:
        code = mask(s.text)[0]
        lost = _lost_updates(code, s.text)
        atomic = [(m.start(), _down(m)) for p in _ATOMIC for m in p.finditer(s.text)]
        for pos, down in [*lost, *_distinct(atomic, s.text)]:
            spot = _spot(s, pos)
            money.balance_writes += 1
            money.balance_write = money.balance_write or spot
            if down:
                money.debit = money.debit or spot
        if lost:
            money.lost_update = money.lost_update or _spot(s, lost[0][0])
        charge = _PROVIDER.search(code)
        if charge:
            money.provider = money.provider or _spot(s, charge.start())
        writes = [m for m in _WRITE.finditer(code) if not _is_other(code, m)]
        money.writes += len(writes) + len(_SQL_WRITE.findall(s.text))
        money.writes_money = money.writes_money or bool(_SQL_WRITE.search(s.text)) or any(
            _ABOUT_MONEY.search(m.group("recv")) or _ABOUT_MONEY.search(code[m.end():close(code, m.end() - 1)])
            for m in writes)
        money.ledger = money.ledger or any(
            _LEDGER_WRITE.search(line) and _LEDGER.search(re.sub(r"\btransaction\s*(?:[(:,}]|$)", "", line)) for line in s.text.split("\n"))

    text = "\n".join([*(s.text for s in snippets), before])
    money.transaction = bool(_TRANSACTION.search(text))
    money.lock = bool(_LOCK.search(text))
    money.covered = bool(_COVERED.search(text))
    money.compared = money.covered or bool(_COMPARED.search(text))
    money.once = bool(_ONCE.search(text))
    money.state = bool(_STATE.search(text))
    if amounts:
        names = amounts | _aliases(text, amounts)
        money.has_floor = _has_floor(text, names) or any(
            re.search(r"\b(?:const|function|async)?\s*\w*(?:amount|money|positive)\w*", s.text[:80], _I)
            and re.search(rf"[\w)]\s*(?:<=?|>=?)\s*{_FLOOR}", s.text) for s in snippets[1:])
        money.has_ceiling = _has_ceiling(text, names)
    return money


def _down(m: re.Match) -> bool:
    found = m.groupdict()
    return found.get("sign") == "-" or (found.get("name") or "").lower() in ("decrement", "minus", "sub", "subtract")


def _lost_updates(code: str, text: str) -> List[Tuple[int, bool]]:
    found = [(m.start(), _down(m)) for p in (_IN_PLACE, _ASSIGNED) for m in p.finditer(code)]
    # An object with a new balance: written somewhere, unless it is the answer.
    found += [(m.start(), _down(m)) for m in _WRITTEN.finditer(code) if not _ANSWER.search(code[:m.start()])]
    for m in _CALCULATED.finditer(code):
        name = re.escape(m.group("var"))
        used = re.search(rf"{_FIELD}\s*=\s*{name}\b", code[m.end():], _I) or any(
            not _ANSWER.search(code[:m.end() + u.start()])
            for u in re.finditer(rf"{_KEY}\s*{name}\b|\{{\s*{name}\s*\}}", code[m.end():], _I)
            if ":" in u.group() or re.fullmatch(_B, m.group("var"), _I))
        if used or _SQL_SET.search(text):
            found.append((m.start(), _down(m)))
    return sorted(set(found))


def _distinct(found: List[Tuple[int, bool]], text: str) -> List[Tuple[int, bool]]:
    """Two patterns can match one statement: count a line once."""
    lines = {}
    for pos, down in sorted(found):
        line = text.count("\n", 0, pos)
        lines[line] = (pos, down or lines.get(line, (0, False))[1])
    return list(lines.values())


def _is_other(code: str, m: re.Match) -> bool:
    """``hash.update(...)`` and the like do not write to a database; payment services count apart."""
    recv = m.group("recv")
    if recv and re.search(rf"(?<![\w$.]){re.escape(recv)}\s*\.\s*(?:has|add)\s*\(", code):
        return True  # a Set or Map in memory
    before = code[max(0, m.start() - 120):m.start()].rsplit(";", 1)[-1] if recv == ")" else recv
    return bool(not recv or _NOT_DATABASE.search(before.split("\n\n")[-1]) or re.match(rf"(?:this\.)?{_SERVICE}", recv, _I))


def _aliases(text: str, names: Set[str]) -> Set[str]:
    """``value`` in ``const value = Number(req.body.amount)``."""
    n = _named(names)
    return {m.group(1) for m in re.finditer(
        rf"\b(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*(?!await\b)[^;\n{{}}]*?{n}", text)}


def _spot(s: Snippet, pos: int) -> Spot:
    line = s.text.count("\n", 0, pos)
    return Spot(f"{s.file}:{s.line + line}", s.text.split("\n")[line].strip()[:200])
