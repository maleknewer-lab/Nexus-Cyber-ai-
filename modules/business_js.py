"""
Mistakes in the logic of a JavaScript route that a scanner for injections does not see.

* :func:`unchecked_quantity`: how many the user wants comes from the request, and nothing
  refuses a negative number;
* :func:`skippable_payment`: the way to pay is chosen by the request, and a value that the
  code does not know gets past the payment.

Patterns, not proofs, like :mod:`modules.money_js`: the result is something to test.
"""

from __future__ import annotations

import re
from typing import List, Set

from modules.money_js import has_floor
from modules.routes.js_source import close, mask

_I = re.IGNORECASE
QUANTITY = re.compile(r"^(?:\w*_)?(?:quantity|qty|quantities|seats|tickets|units|passengers|guests|persons|nights)$|^\w*Quantity$|"
                      r"^(?:num(?:ber)?_?of_?\w+)$", _I)
_WAY_TO_PAY = r"[\w$.?]*\b(?:pay(?:ment)?|billing|checkout)_?(?:mode|method|type|option|provider)\b"
_BRANCH = re.compile(rf"\bif\s*\(\s*(?P<var>{_WAY_TO_PAY})\s*===?\s*(['\"])(?P<value>[\w-]+)\2\s*\)\s*\{{", _I)
_GRANTS = re.compile(r"\.(?:update|updateOne|updateMany|create|insert\w*|save|findByIdAndUpdate|findOneAndUpdate|upsert)\s*\(")


def unchecked_quantity(code: str, fields: Set[str]) -> List[str]:
    """Those of ``fields`` that are a number of things and that ``code`` never compares with a lower limit."""
    named = {f for f in fields if QUANTITY.match(f)}
    return sorted(named) if named and not has_floor(code, named) else []


def skippable_payment(code: str) -> List[str]:
    """
    The ways to pay that ``code`` knows, if any other value reaches what comes after the
    payment: ``if (mode === 'card') {...}`` without an ``else`` and without a list of
    allowed values.
    """
    plain, text = mask(code)
    branches = list(_BRANCH.finditer(text))
    if not branches:
        return []
    var = branches[0].group("var")
    same = [b for b in branches if b.group("var") == var]
    name = re.escape(re.split(r"\??\.", var)[-1])
    if re.search(rf"\.includes\s*\([^()]*{name}\b|\bif\s*\([^{{}};]*\b{name}\s*!==?|\bswitch\s*\([^()]*{name}|"
                 rf"\b{name}['\"]?\s*:\s*[\w.]*(?:enum|oneOf|literal|union|valid|nativeEnum)\b|"
                 rf"['\"]{name}['\"][^;]*\b(?:isIn|isEnum|matches)\b|!\s*[\w$.]*\b{name}\b|\[\s*[\w$.?]*{name}\s*\]", text, _I):
        return []
    end = 0
    for b in same:
        end = max(end, close(plain, b.end() - 1))
        if re.match(r"\}\s*else(?!\s*if\b)", plain[close(plain, b.end() - 1):]):
            return []
    return sorted({b.group("value") for b in same}) if _GRANTS.search(plain, end) else []
