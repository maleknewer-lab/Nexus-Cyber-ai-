"""Knowledge-base content and lookup."""

import re

import pytest

import knowledge_base
from core.finding import Finding, OwaspCategory, Severity


def mk(title="x", owasp=OwaspCategory.UNMAPPED, module="dast", tags=(), check=None):
    return Finding(title=title, severity=Severity.LOW, owasp_category=owasp, target="t",
                   source_module=module, tags=list(tags), evidence={"check_id": check})


def test_entries_are_complete_and_unambiguous():
    entries = knowledge_base.entries()
    assert len({e.id for e in entries}) == len(entries)
    cwes = [c for e in entries for c in e.cwe]
    assert len(set(cwes)) == len(cwes)
    for e in entries:
        assert all(re.search("[\u0600-\u06ff]", text) for text in (e.title, e.explanation, e.fix)), e.id


def test_every_owasp_category_has_a_general_entry():
    for category in OwaspCategory:
        found = knowledge_base.lookup(mk(owasp=category))
        assert (found is None) == (category == OwaspCategory.UNMAPPED)


@pytest.mark.parametrize("finding, expected", [
    (mk(module="sca", title="lodash: Command Injection", tags=["CWE-78"]), "vulnerable-dependency"),
    (mk(module="sast", tags=["CWE-89: Improper Neutralization"], check="a.b"), "sql-injection"),
    (mk(module="sast", check="javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret"), "hardcoded-secret"),
    # The sentence mentions cookies and XSS, but the rule is about CSRF.
    (mk(module="sast", title="Cookies are sent; also leads to XSS", tags=["CWE-352"], check="r"), "csrf"),
    (mk(title="Content Security Policy (CSP) Header Not Set", tags=["CWE-693"]), "csp"),
    (mk(title="Strict-Transport-Security Header Not Set", tags=["CWE-319"]), "hsts"),
    (mk(module="recon", title="Missing security header: x-frame-options"), "clickjacking"),
    (mk(module="recon", title="Open port 22/tcp on 10.0.0.1"), "open-port"),
    (mk(tags=["CWE-918"]), "ssrf"),
    # The path in the title is not about CSRF.
    (mk(module="authz", title="x: GET /csrf/:id", tags=["CWE-862"], check="authz-missing-auth"), "missing-authorization"),
    (mk(module="authz", tags=["CWE-841"], check="authz-workflow-test"), "business-logic"),
    (mk(module="authz", tags=["CWE-345"], check="authz-webhook"), "webhook-signature"),
])
def test_lookup(finding, expected):
    assert knowledge_base.lookup(finding).id == expected
