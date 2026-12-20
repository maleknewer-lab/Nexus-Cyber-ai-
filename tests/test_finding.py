"""Finding schema round-trip tests."""

import json

from core.finding import (
    Finding,
    FindingStatus,
    OwaspCategory,
    Severity,
    findings_to_json,
)


def sample():
    return Finding(
        title="Missing security header: content-security-policy",
        severity=Severity.MEDIUM,
        owasp_category=OwaspCategory.A05_SECURITY_MISCONFIGURATION,
        target="web1",
        source_module="recon",
        description="CSP header absent.",
        evidence={"status_code": 200},
        location="http://localhost:3000",
        tags=["recon", "headers"],
    )


def test_defaults_populated():
    f = sample()
    assert f.id
    assert f.detected_at
    assert f.status == FindingStatus.OPEN


def test_to_dict_uses_enum_values():
    d = sample().to_dict()
    assert d["severity"] == "medium"
    assert d["owasp_category"] == OwaspCategory.A05_SECURITY_MISCONFIGURATION.value
    assert d["status"] == "open"


def test_json_round_trip():
    f = sample()
    restored = Finding.from_dict(json.loads(f.to_json()))
    assert restored.id == f.id
    assert restored.severity == f.severity
    assert restored.owasp_category == f.owasp_category
    assert restored.evidence == f.evidence


def test_severity_ranking():
    assert Severity.CRITICAL.rank > Severity.LOW.rank


def test_findings_to_json_is_array():
    data = json.loads(findings_to_json([sample(), sample()]))
    assert isinstance(data, list) and len(data) == 2
