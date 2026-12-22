"""CWE / tag -> OWASP mapping tests."""

from core.finding import OwaspCategory as O
from core.owasp_map import owasp_from_cwes, owasp_from_tags, parse_cwe


def test_parse_cwe_variants():
    assert parse_cwe("CWE-79") == 79
    assert parse_cwe("cwe-89") == 89
    assert parse_cwe(918) == 918
    assert parse_cwe("-1") is None  # ZAP uses -1 for "no CWE"
    assert parse_cwe(None) is None
    assert parse_cwe("") is None
    assert parse_cwe(0) is None


def test_owasp_from_cwes():
    assert owasp_from_cwes(["89"]) == O.A03_INJECTION
    assert owasp_from_cwes(["CWE-918"]) == O.A10_SSRF
    assert owasp_from_cwes([693]) == O.A05_SECURITY_MISCONFIGURATION
    assert owasp_from_cwes(["99999", "22"]) == O.A01_BROKEN_ACCESS_CONTROL
    assert owasp_from_cwes([]) == O.UNMAPPED
    assert owasp_from_cwes(["99999"]) == O.UNMAPPED


def test_owasp_from_tags_specific_first():
    assert owasp_from_tags(["cve", "ssrf"]) == O.A10_SSRF
    assert owasp_from_tags(["exposure", "config"]) == O.A05_SECURITY_MISCONFIGURATION
    assert owasp_from_tags(["tech"]) == O.UNMAPPED
