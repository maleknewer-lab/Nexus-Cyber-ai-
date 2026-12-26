"""
Per-vulnerability-type PoC generators.

Each generator is a small, pure function that takes a classified
:class:`Context` (a finding plus the HTTP endpoint we could extract from it)
and returns a :class:`~poc.poc.Poc`. A registry maps a vulnerability-class key
to its generator, so a new class is added by writing one function and listing
it in :data:`GENERATORS` — the pipeline never changes.

Classification is deliberately conservative: CWE tags first, then OWASP
category, then keywords in the title / rule id. Anything unrecognised falls
back to a generic, non-destructive reproduction (or manual steps when there is
no endpoint to hit), so every finding can still get a useful PoC.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from core.finding import Finding, OwaspCategory
from poc.poc import HttpRequest, Poc

# ---------------------------------------------------------------------------
# Context: what we could extract from the finding to build a PoC.
# ---------------------------------------------------------------------------


@dataclass
class Context:
    finding: Finding
    vuln_type: str
    # HTTP endpoint, when the finding carries one (DAST / recon). None for most
    # SAST findings, which point at source (file:line) rather than a live URL.
    method: Optional[str] = None
    url: Optional[str] = None
    param: Optional[str] = None

    @property
    def has_endpoint(self) -> bool:
        return bool(self.url) and _is_http(self.url)


def _is_http(url: Optional[str]) -> bool:
    return bool(url) and str(url).lower().startswith(("http://", "https://"))


def _first_instance(finding: Finding) -> Dict[str, object]:
    """The first ZAP-style instance ({uri, method, param, ...}), if any."""
    instances = finding.evidence.get("instances")
    if isinstance(instances, list):
        for inst in instances:
            if isinstance(inst, dict) and inst.get("uri"):
                return inst
    return {}


def _endpoint(finding: Finding):
    """Extract (method, url, param) from a finding, or (None, None, None)."""
    inst = _first_instance(finding)
    if inst.get("uri"):
        return (str(inst.get("method") or "GET").upper(), str(inst["uri"]),
                str(inst["param"]) if inst.get("param") else None)
    loc = finding.location or ""
    if _is_http(loc):
        return ("GET", loc, None)
    return (None, None, None)


# ---------------------------------------------------------------------------
# Classification.
# ---------------------------------------------------------------------------

_CWE_TYPES = {
    "CWE-89": "sql-injection",
    "CWE-564": "sql-injection",
    "CWE-79": "xss",
    "CWE-80": "xss",
    "CWE-77": "command-injection",
    "CWE-78": "command-injection",
    "CWE-22": "path-traversal",
    "CWE-23": "path-traversal",
    "CWE-35": "path-traversal",
    "CWE-98": "path-traversal",
    "CWE-918": "ssrf",
    "CWE-601": "open-redirect",
    "CWE-639": "idor",
    "CWE-566": "idor",
    "CWE-798": "hardcoded-secret",
    "CWE-259": "hardcoded-secret",
    "CWE-502": "insecure-deserialization",
}

_KEYWORD_TYPES = [
    ("sql-injection", ("sql injection", "sqli", "sql-injection")),
    ("xss", ("cross-site scripting", "cross site scripting", "xss")),
    ("command-injection", ("command injection", "os command", "rce", "code injection")),
    ("path-traversal", ("path traversal", "directory traversal", "local file inclusion",
                        "lfi", "arbitrary file read")),
    ("ssrf", ("ssrf", "server-side request forgery", "server side request forgery")),
    ("open-redirect", ("open redirect", "unvalidated redirect")),
    ("idor", ("idor", "insecure direct object", "broken object level", "bola",
              "broken access control", "missing authorization", "missing authentication",
              "unprotected route")),
    ("hardcoded-secret", ("hardcoded secret", "hard-coded", "hardcoded credential",
                          "api key", "secret key", "exposed secret")),
    ("vulnerable-dependency", ("vulnerable", "outdated", "known vulnerabilit", "advisory", "cve")),
]


def classify(finding: Finding) -> str:
    """Return a stable vulnerability-class key for ``finding``."""
    tags = {str(t).upper() for t in finding.tags}
    for cwe, vtype in _CWE_TYPES.items():
        if cwe in tags:
            return vtype

    haystack = " ".join([
        str(finding.title or ""), str(finding.description or ""),
        str(finding.evidence.get("check_id") or ""),
    ]).lower()
    for vtype, needles in _KEYWORD_TYPES:
        if any(n in haystack for n in needles):
            return vtype

    # SCA findings (A06) are about dependencies even without a keyword match.
    if finding.source_module == "sca" or finding.owasp_category == OwaspCategory.A06_VULNERABLE_COMPONENTS:
        return "vulnerable-dependency"
    if finding.owasp_category == OwaspCategory.A10_SSRF:
        return "ssrf"
    if finding.owasp_category == OwaspCategory.A01_BROKEN_ACCESS_CONTROL:
        return "idor"
    if finding.owasp_category == OwaspCategory.A03_INJECTION:
        return "sql-injection"
    return "generic"


# ---------------------------------------------------------------------------
# Request building helpers (pure).
# ---------------------------------------------------------------------------

_DEFAULT_PARAM = "id"


def _with_param(url: str, param: str, value: str) -> str:
    """Return ``url`` with query ``param`` set to ``value`` (added if absent)."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(query), ""))


def _http_poc(ctx: Context, payload: str, *, vuln_type: str, title: str, summary: str,
              expected: str, param_hint: str = _DEFAULT_PARAM,
              check: Optional[Dict[str, object]] = None) -> Poc:
    """
    Build a runnable HTTP PoC that places ``payload`` in a parameter.

    GET → the payload goes in the query string; other methods → a urlencoded
    form body. The resulting request is inert until :mod:`poc.runner` replays
    it against a *local* target. ``check`` carries the machine-checkable rules
    :mod:`poc.verifier` uses to judge the response (``None`` = human judges).
    """
    method = (ctx.method or "GET").upper()
    param = ctx.param or param_hint
    headers = {"User-Agent": "nexus-poc/1.0"}
    if method == "GET":
        request = HttpRequest(method, _with_param(ctx.url, param, payload), headers)
    else:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        # Keep any existing query params; the injected value goes in the body.
        request = HttpRequest(method, ctx.url, headers, body=urlencode({param: payload}))
    content = request.as_raw()
    return Poc(finding_id=ctx.finding.id, vuln_type=vuln_type, title=title, summary=summary,
               language="http", content=content, runnable=True, request=request,
               expected=expected, check=check)


# ---------------------------------------------------------------------------
# Machine-checkable verdict rules, one set per class that the verifier can
# judge automatically. Signatures are deliberately specific to the payloads
# above so a match is strong evidence, not a coincidence.
# ---------------------------------------------------------------------------

_CHECK_SQLI = {
    "confirm_body": [
        r"SQLITE_ERROR", r"SQLITE_CONSTRAINT", r"Sequelize[A-Za-z]*Error",
        r"You have an error in your SQL syntax", r"SQL syntax.*MySQL",
        r"unterminated quoted string", r"syntax error at or near",
        r"ORA-\d{5}", r"PG::\w+Error", r"psycopg2\.", r"sqlite3\.OperationalError",
        r"near \"[^\"]*\": syntax error",
    ],
}
# The exact injected script, reflected un-escaped vs. HTML-escaped.
_CHECK_XSS = {
    "confirm_body": [r"<script>alert\(document\.domain\)</script>"],
    "reject_body": [r"&lt;script&gt;alert\(document\.domain\)",
                    r"&#(?:60|x3c);script"],
}
_CHECK_CMDI = {"confirm_body": [r"uid=\d+\([^)]+\)\s+gid=\d+"]}
_CHECK_TRAVERSAL = {
    "confirm_body": [r"root:.*:0:0:", r"\[fonts\][\s\S]*\[extensions\]",
                     r"for 16-bit app support"],
}
_CHECK_OPEN_REDIRECT = {
    "confirm_status": [301, 302, 303, 307, 308],
    "confirm_header": {"name": "location", "regex": r"^https?://(?:www\.)?example\.org"},
}


def _manual_poc(ctx: Context, *, vuln_type: str, title: str, summary: str, steps: List[str],
                payload: str = "", expected: str = "") -> Poc:
    """A non-runnable, text PoC: the payload plus manual steps to reproduce."""
    lines = [summary, ""]
    if payload:
        lines += ["الحمولة (payload):", f"    {payload}", ""]
    loc = ctx.finding.location
    if loc:
        lines.append(f"الموضع: {loc}")
    lines.append("خطوات إعادة الإظهار (على نسخة محلية):")
    lines += [f"  {i}. {s}" for i, s in enumerate(steps, 1)]
    return Poc(finding_id=ctx.finding.id, vuln_type=vuln_type, title=title, summary=summary,
               language="text", content="\n".join(lines), runnable=False, expected=expected)


# ---------------------------------------------------------------------------
# Generators, one per vulnerability class.
# ---------------------------------------------------------------------------


def _gen_sqli(ctx: Context) -> Poc:
    payload = "' OR '1'='1' -- "
    summary = "حقن SQL: إدخال يكسر بنية الاستعلام للوصول إلى بيانات أو تجاوز التحقق."
    expected = ("ثغرة إذا تغيّرت النتيجة مقارنةً بقيمة سليمة (صفوف إضافية، تجاوز تسجيل الدخول، "
                "أو رسالة خطأ من قاعدة البيانات). سليم إذا عاملها التطبيق كنص عادي.")
    if ctx.has_endpoint:
        return _http_poc(ctx, payload, vuln_type="sql-injection",
                         title="إثبات حقن SQL", summary=summary, expected=expected,
                         check=_CHECK_SQLI)
    return _manual_poc(ctx, vuln_type="sql-injection", title="إثبات حقن SQL", summary=summary,
                       payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "أرسل الحمولة في المُدخل المتأثر (حقل نموذج أو بارامتر).",
                              "قارن الاستجابة بإدخال سليم؛ اختلاف السلوك يؤكد الحقن.",
                              "لتأكيد زمني استخدم: ' OR SLEEP(5) -- وراقب زمن الاستجابة."])


def _gen_xss(ctx: Context) -> Poc:
    payload = "<script>alert(document.domain)</script>"
    summary = "XSS: حقن سكربت ينفَّذ في متصفح المستخدم عند انعكاس الإدخال دون تهريب."
    expected = ("ثغرة إذا ظهرت الحمولة في صفحة الرد داخل سياق HTML/JS دون تهريب (يظهر التنبيه). "
                "سليم إذا انعكست مهرَّبة كنص (&lt;script&gt;).")
    if ctx.has_endpoint:
        poc = _http_poc(ctx, payload, vuln_type="xss", title="إثبات XSS منعكس",
                        summary=summary, expected=expected, param_hint="q",
                        check=_CHECK_XSS)
        return poc
    return _manual_poc(ctx, vuln_type="xss", title="إثبات XSS", summary=summary,
                       payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "أدخِل الحمولة في الحقل المتأثر واعرض الصفحة التي تعكسها.",
                              "ظهور نافذة التنبيه يؤكد تنفيذ السكربت."])


def _gen_cmdi(ctx: Context) -> Poc:
    payload = "127.0.0.1; id"
    summary = "حقن أوامر نظام: إلحاق أمر shell بإدخال يُمرَّر إلى الصدفة."
    expected = "ثغرة إذا ظهر ناتج الأمر (مثل مخرجات id) في الرد. سليم إذا رُفض أو عومل كنص."
    if ctx.has_endpoint:
        return _http_poc(ctx, payload, vuln_type="command-injection",
                         title="إثبات حقن أوامر", summary=summary, expected=expected,
                         param_hint="host", check=_CHECK_CMDI)
    return _manual_poc(ctx, vuln_type="command-injection", title="إثبات حقن أوامر", summary=summary,
                       payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "مرّر الحمولة إلى المُدخل الذي يصل إلى تنفيذ أمر نظام.",
                              "ظهور ناتج الأمر في الرد يؤكد الحقن."])


def _gen_path_traversal(ctx: Context) -> Poc:
    payload = "../../../../etc/passwd"
    summary = "اجتياز المسارات: الخروج من المجلد المقصود لقراءة ملفات خارجه."
    expected = ("ثغرة إذا عاد محتوى ملف خارج المجلد المسموح (مثل سطور /etc/passwd). "
                "سليم إذا رُفض أو طُهّر المسار.")
    if ctx.has_endpoint:
        return _http_poc(ctx, payload, vuln_type="path-traversal",
                         title="إثبات اجتياز المسارات", summary=summary, expected=expected,
                         param_hint="file", check=_CHECK_TRAVERSAL)
    return _manual_poc(ctx, vuln_type="path-traversal", title="إثبات اجتياز المسارات",
                       summary=summary, payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "ضع الحمولة في البارامتر الذي يحدّد اسم الملف.",
                              "عودة محتوى ملف خارج المجلد تؤكد الثغرة.",
                              "على ويندوز جرّب: ..\\..\\..\\..\\windows\\win.ini"])


def _gen_ssrf(ctx: Context) -> Poc:
    payload = "http://127.0.0.1:80/"
    summary = "SSRF: دفع الخادم لإرسال طلب إلى وجهة يتحكم بها المهاجم (خدمات داخلية)."
    expected = ("ثغرة إذا جلب الخادم الوجهة الداخلية وأعاد ردها أو اختلف سلوكه بها. "
                "سليم إذا مُنع النطاق الداخلي أو حُصرت الوجهات بقائمة سماح.")
    note = ("استبدل الوجهة بعنوان خدمة داخلية حقيقية على نسختك المحلية لإثبات الوصول "
            "(مثل خدمة بيانات التعريف السحابية في بيئتك).")
    if ctx.has_endpoint:
        poc = _http_poc(ctx, payload, vuln_type="ssrf", title="إثبات SSRF",
                        summary=summary, expected=expected, param_hint="url")
        poc.content += "\n\n# " + note
        return poc
    return _manual_poc(ctx, vuln_type="ssrf", title="إثبات SSRF", summary=summary,
                       payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "مرّر عنوان URL داخلياً في البارامتر الذي يجلبه الخادم.",
                              note,
                              "جلب الخادم للوجهة الداخلية يؤكد الثغرة."])


def _gen_open_redirect(ctx: Context) -> Poc:
    payload = "https://example.org/nexus-poc"
    summary = "إعادة توجيه مفتوحة: توجيه المستخدم إلى نطاق خارجي يتحكم به المهاجم."
    expected = ("ثغرة إذا ردّ الخادم بـ 30x وترويسة Location إلى النطاق الخارجي. "
                "سليم إذا حصر الوجهة بنطاقك أو تجاهلها.")
    if ctx.has_endpoint:
        return _http_poc(ctx, payload, vuln_type="open-redirect",
                         title="إثبات إعادة التوجيه المفتوحة", summary=summary, expected=expected,
                         param_hint="next", check=_CHECK_OPEN_REDIRECT)
    return _manual_poc(ctx, vuln_type="open-redirect", title="إثبات إعادة التوجيه المفتوحة",
                       summary=summary, payload=payload, expected=expected,
                       steps=["شغّل نسخة محلية من التطبيق.",
                              "افتح رابط إعادة التوجيه مع البارامتر مضبوطاً على نطاق خارجي.",
                              "تحويلك إلى النطاق الخارجي يؤكد الثغرة."])


def _gen_idor(ctx: Context) -> Poc:
    summary = ("خلل بالتحكم بالوصول (IDOR / صلاحيات ناقصة): الوصول إلى مورد أو إجراء "
               "يخص مستخدماً آخر، أو دون تسجيل دخول، بتغيير المعرّف.")
    expected = ("ثغرة إذا عاد مورد مستخدم آخر (200 ببياناته) أو نجح الإجراء بلا صلاحية. "
                "سليم إذا رُدّ 401/403 أو لم يُعد إلا موارد الحساب الحالي.")
    if ctx.has_endpoint:
        request = HttpRequest((ctx.method or "GET").upper(),
                              _bump_id(ctx.url, ctx.param), {"User-Agent": "nexus-poc/1.0"})
        content = (request.as_raw()
                   + "\n\n# كرّر الطلب بمعرّف يخص مستخدماً آخر وبدون/بترويسة مصادقة مختلفة.")
        return Poc(finding_id=ctx.finding.id, vuln_type="idor", title="إثبات IDOR / تجاوز الصلاحيات",
                   summary=summary, language="http", content=content, runnable=True,
                   request=request, expected=expected)
    return _manual_poc(ctx, vuln_type="idor", title="إثبات IDOR / تجاوز الصلاحيات",
                       summary=summary, expected=expected,
                       steps=["سجّل دخول حسابين اثنين على نسختك المحلية.",
                              "بحساب (أ) اطلب مورداً يخص حساب (ب) بتغيير المعرّف في المسار/البارامتر.",
                              "جرّب الطلب نفسه بلا ترويسة مصادقة.",
                              "عودة بيانات (ب)، أو نجاح الإجراء دون صلاحية، يؤكد الخلل."])


def _gen_vulnerable_dependency(ctx: Context) -> Poc:
    f = ctx.finding
    pkg = f.evidence.get("package")
    version = f.evidence.get("version")
    cves = [t for t in f.tags if str(t).upper().startswith("CVE-")]
    ident = f"{pkg}@{version}" if pkg else (cves[0] if cves else f.title)
    summary = (f"مكوّن فيه ثغرة معروفة: {ident}. الإثبات هنا إرشادي — راجع الإفصاح/الـ CVE "
               "ونفّذ استغلاله فقط على نسخة محلية بنفس إصدار المكتبة.")
    steps = ["راجع تفاصيل الثغرة في الإفصاح (CVE/Advisory) المذكور في المراجع.",
             f"ثبّت نسخة محلية تستخدم الإصدار المتأثر ({ident}).",
             "اتبع خطوات إعادة الإظهار من الإفصاح على تلك النسخة المحلية.",
             "أكّد الإصلاح بالترقية إلى إصدار آمن ثم إعادة الفحص."]
    poc = _manual_poc(ctx, vuln_type="vulnerable-dependency",
                      title="إثبات مكوّن فيه ثغرة معروفة", summary=summary, steps=steps)
    return poc


def _gen_generic(ctx: Context) -> Poc:
    f = ctx.finding
    summary = ("لا يوجد مولّد متخصص لهذا النوع بعد؛ أُنشئ إثبات عام غير مؤذٍ لإعادة إظهار "
               "الموضع والتحقق منه يدوياً على نسخة محلية.")
    if ctx.has_endpoint:
        request = HttpRequest((ctx.method or "GET").upper(), ctx.url, {"User-Agent": "nexus-poc/1.0"})
        content = (request.as_raw()
                   + "\n\n# طلب لإعادة زيارة الموضع المتأثر على نسختك المحلية، ثم تحقّق يدوياً.")
        return Poc(finding_id=f.id, vuln_type="generic", title="إثبات عام (إعادة إظهار الموضع)",
                   summary=summary, language="http", content=content, runnable=True,
                   request=request, expected="راجع وصف النتيجة لتحديد السلوك السليم مقابل الثغرة.")
    return _manual_poc(ctx, vuln_type="generic", title="إثبات عام (خطوات يدوية)", summary=summary,
                       expected="راجع وصف النتيجة لتحديد السلوك السليم مقابل الثغرة.",
                       steps=["راجع وصف النتيجة وموضعها.",
                              "أعد إظهار الشرط الموصوف على نسخة محلية تملكها.",
                              "وثّق الفرق بين السلوك المتوقع والسلوك الفعلي."])


def _bump_id(url: str, param: Optional[str]) -> str:
    """Nudge a numeric id in the path or in ``param`` to probe for IDOR."""
    if param:
        parts = urlsplit(url)
        query = parse_qsl(parts.query, keep_blank_values=True)
        bumped = []
        for key, value in query:
            if key == param:
                value = str(int(value) + 1) if value.isdigit() else f"{value}2"
            bumped.append((key, value))
        if param not in dict(query):
            bumped.append((param, "2"))
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(bumped), ""))
    # Replace the last numeric path segment with its successor.
    def _inc(match: "re.Match[str]") -> str:
        return str(int(match.group(0)) + 1)
    parts = urlsplit(url)
    path, n = re.subn(r"\d+(?=/?$)", _inc, parts.path or "/")
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


GENERATORS: Dict[str, Callable[[Context], Poc]] = {
    "sql-injection": _gen_sqli,
    "xss": _gen_xss,
    "command-injection": _gen_cmdi,
    "path-traversal": _gen_path_traversal,
    "ssrf": _gen_ssrf,
    "open-redirect": _gen_open_redirect,
    "idor": _gen_idor,
    "hardcoded-secret": _gen_generic,  # no live PoC; demonstrated by the code evidence itself
    "insecure-deserialization": _gen_generic,
    "vulnerable-dependency": _gen_vulnerable_dependency,
    "generic": _gen_generic,
}


def generate(finding: Finding) -> Optional[Poc]:
    """
    Build a PoC for ``finding``, or ``None`` when no PoC is meaningful.

    Pure: never sends a request, never reads a file.
    """
    from core.fingerprint import is_diagnostic

    # Informational / diagnostic findings are not vulnerabilities to demonstrate.
    if is_diagnostic(finding):
        return None

    vuln_type = classify(finding)
    method, url, param = _endpoint(finding)
    ctx = Context(finding=finding, vuln_type=vuln_type, method=method, url=url, param=param)
    generator = GENERATORS.get(vuln_type, _gen_generic)
    return generator(ctx)
