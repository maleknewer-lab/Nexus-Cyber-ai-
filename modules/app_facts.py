"""
What holds for a whole application, not for one route: how it protects its cookies and
what bodies it accepts. :mod:`modules.authz` needs this to judge forged requests (CSRF),
which one setting in one file can rule out everywhere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from modules.routes.nextjs import NextProject

_I = re.IGNORECASE
_CSRF_GUARD = re.compile(
    r"\b(?:csurf|lusca)\s*(?:\.\s*csrf\s*)?\(|\bdoubleCsrf\s*\(|\bcsrfSync\s*\(|['\"](?:tiny-csrf|csrf-csrf|csrf-sync|@edge-csrf/[\w-]+)['\"]|"
    r"\b\w*(?:verify|validate|check|require)_?(?:csrf|xsrf|origin)\w*\s*\(|\.validate_?csrf|"
    r"\buse\s*\(\s*\w*(?:csrf|xsrf)\w*(?:\.\w+)?\s*[(),]", _I)
_SETS_COOKIE = re.compile(r"\.cookie\s*\(\s*['\"`\w]|\bcookies\s*(?:\(\s*\)\s*\)?)?\s*\.set\s*\(|\bsession\s*\(\s*\{|\bcookieSession\s*\(", _I)
_SAME_SITE = re.compile(r"\bsame_?site['\"]?\s*[:=]\s*(?P<value>true|['\"](?:strict|lax)['\"]|false|['\"]none['\"])", _I)
_FORMS = re.compile(r"\burlencoded\s*\(|\bbodyParser\s*\(\s*\)|\bmulter\s*\(|\bformidable\b|\bbusboy\b|\bexpress-fileupload\b", _I)


@dataclass(frozen=True)
class App:
    """Nothing is known by default, and then nothing is ruled out."""

    csrf_guard: bool = False      # something checks a CSRF token or the Origin header for the application
    same_site: bool = False       # cookies are limited to the own site (Lax or Strict)
    cross_site: bool = False      # a cookie is sent from other sites on purpose (None)
    forms: bool = True            # bodies a plain HTML form can send are read


def read_app(root: str | Path) -> App:
    project = NextProject(Path(root))
    guard = limited = open_ = forms = sets = False
    for f in filter(None, project._files.values()):
        guard = guard or bool(_CSRF_GUARD.search(f.text))
        sets = sets or bool(_SETS_COOKIE.search(f.code))
        forms = forms or bool(_FORMS.search(f.text))
        for m in _SAME_SITE.finditer(f.text):
            strict = m.group("value").strip("'\"").lower() in ("true", "strict", "lax")
            limited, open_ = limited or strict, open_ or not strict
    return App(csrf_guard=guard, same_site=limited and not open_, cross_site=open_, forms=forms)
