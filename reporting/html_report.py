"""
HTML report of one scan: a single self-contained file, in Arabic.

Findings are grouped by OWASP category, then by vulnerability type with its
knowledge-base explanation, worst first. Scanner output quotes the scanned app
and is therefore untrusted: Jinja's autoescaping is on, only http(s) links
become links, and a CSP inside the file allows nothing but its own style and
script.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

import knowledge_base
from core.finding import Finding, OwaspCategory, Severity
from core.fingerprint import is_diagnostic
from core.history import is_active
from modules.sca import DEV_TAG
from reporting.packages import by_package, is_package
from reporting.scan_view import ScanView

_HERE = Path(__file__).parent

SEVERITY_AR = {
    Severity.CRITICAL: "حرجة", Severity.HIGH: "عالية", Severity.MEDIUM: "متوسطة",
    Severity.LOW: "منخفضة", Severity.INFO: "معلومات",
}
OWASP_AR = {
    "A01": "خلل التحكم بالوصول", "A02": "إخفاقات التشفير", "A03": "الحقن",
    "A04": "التصميم غير الآمن", "A05": "الإعداد الأمني الخاطئ",
    "A06": "مكونات قديمة أو فيها ثغرات", "A07": "إخفاقات الهوية والمصادقة",
    "A08": "إخفاقات سلامة البرمجيات والبيانات", "A09": "إخفاقات التسجيل والمراقبة",
    "A10": "تزوير الطلبات من جهة الخادم",
}
_STATE_AR = {"done": "مكتمل", "aborted": "أُوقف لخروجه عن النطاق", "failed": "توقف بسبب خطأ"}
_EVIDENCE_AR = {
    "check_id": "القاعدة", "tool": "الأداة", "confidence": "درجة الثقة", "code": "الكود",
    "package": "المكتبة", "version": "الإصدار", "manifest": "الملف", "used_in": "الاستخدام",
    "comes_with": "تأتي مع", "scan_mode": "نوع الفحص",
    "instance_count": "عدد المواضع", "instances": "أمثلة", "curl": "طلب لإعادة التجربة",
    "extracted": "ما استُخرج", "headers": "الترويسات", "status_code": "رمز الاستجابة",
    "port": "المنفذ", "protocol": "البروتوكول", "service": "الخدمة", "product": "المنتج",
    "disallow": "المسارات", "affected": "كل المواضع المتأثرة", "matcher": "المطابقة", "type": "النوع",
    "also_reported_by": "رصدتها أيضاً القواعد", "checked_before": "تحقق ظاهر قبلها",
    "route": "المسار", "routes": "المسارات", "handler": "دالة المسار", "seen_in": "الموضع في الكود", "middleware": "خطوات التحقق قبله",
}
# Bookkeeping, or already shown elsewhere on the finding.
_EVIDENCE_HIDDEN = {"direct", "imported", "code_hash", "path", "fix", "suppressed_by", "suppressed_reason", "duplicates_merged",
                    "test_plan", "poc", "verification"}


def _evidence(f: Finding) -> List[Dict[str, Any]]:
    rows = []
    for key, value in f.evidence.items():
        if key in _EVIDENCE_HIDDEN or value in (None, "", [], {}):
            continue
        if key == "affected":
            if len(value) <= len(f.evidence.get("instances") or ()):
                continue  # the examples already show them all
            text = "\n".join(map(str, value))
        elif key == "routes":
            text = "\n".join(map(str, value))
        elif key in ("middleware", "comes_with"):
            text = ", ".join(map(str, value))
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False, indent=2)
        else:
            text = str(value)
        rows.append({"label": _EVIDENCE_AR.get(key, key), "text": text,
                     "block": key in ("code", "curl", "affected") or (
                         isinstance(value, (dict, list)) and key not in ("middleware", "comes_with"))})
    return rows


def _by_severity(findings: List[Finding]) -> List[Finding]:
    """Worst first; packages that only developers install after everything else."""
    return sorted(findings, key=lambda f: (DEV_TAG in f.tags, -f.severity.rank, -(f.cvss_score or 0), f.title, f.location or ""))


def _types(findings: List[Finding]) -> List[Dict[str, Any]]:
    """Group by knowledge-base entry, the type with the worst finding first."""
    groups: Dict[Optional[str], Dict[str, Any]] = {}
    for f in _by_severity(findings):
        entry = knowledge_base.lookup(f)
        key = entry.id if entry else None
        groups.setdefault(key, {"kb": entry, "findings": []})["findings"].append(f)
    for group in groups.values():
        group["packages"] = by_package(group["findings"])
        group["findings"] = [f for f in group["findings"] if not is_package(f)]
    return list(groups.values())


def _categories(findings: List[Finding]) -> List[Dict[str, Any]]:
    out = []
    for category in OwaspCategory:  # declared A01..A10, UNMAPPED last
        members = [f for f in findings if f.owasp_category == category]
        code, _, name = category.value.partition("-")
        mapped = category != OwaspCategory.UNMAPPED
        out.append({
            "anchor": code.split(":")[0].lower(), "code": code if mapped else "",
            "name": name, "name_ar": OWASP_AR[code[:3]] if mapped else "نتائج دون تصنيف OWASP",
            "mapped": mapped, "total": len(members),
            "counts": Counter(f.severity for f in members), "types": _types(members),
        })
    return out


def _local_time(iso: Optional[str]) -> str:
    try:
        return datetime.fromisoformat(iso or "").astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return ""


def _csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def render(view: ScanView) -> str:
    env = Environment(loader=FileSystemLoader(_HERE), autoescape=True, undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True)
    env.filters["local_time"] = _local_time
    style = (_HERE / "report.css").read_text(encoding="utf-8")
    script = ("addEventListener('beforeprint', () => "
              "document.querySelectorAll('details').forEach(d => { d.open = true; }));")

    record = view.record
    findings = [f for f in record.findings if not is_diagnostic(f)]
    active = [f for f in findings if is_active(f)]
    own = [f for f in active if not is_package(f)]
    packages = by_package(active)
    gaps = [f"{step}: لم تكتمل" for step in record.failed_steps]
    gaps += [f"{f.target}: {f.title}. {f.description}".rstrip(". ")
             for f in record.findings if is_diagnostic(f)]

    return env.get_template("report.html.j2").render(
        view=view, record=record, diff=view.diff, change=view.change,
        fresh_ids={i for i, state in view.change.items() if state == "new"},
        style=Markup(style), script=Markup(script),
        csp=f"default-src 'none'; style-src {_csp_hash(style)}; script-src {_csp_hash(script)}; "
            "base-uri 'none'; form-action 'none'",
        state=_STATE_AR.get(record.state, record.state), gaps=gaps,
        severities=[(s, SEVERITY_AR[s]) for s in reversed(Severity)], severity_ar=SEVERITY_AR,
        counts=Counter(f.severity for f in own), total=len(active), own_total=len(own), packages=packages,
        package_counts=Counter(p.severity for p in packages), advisories=len(active) - len(own), dev_tag=DEV_TAG,
        dev_counts=Counter(f.severity for f in active if DEV_TAG in f.tags),
        categories=_categories(active),
        false_positives=_by_severity([f for f in findings if not is_active(f)]),
        evidence=_evidence,
        is_link=lambda url: url.lower().startswith(("http://", "https://")),
    )
