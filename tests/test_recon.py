"""
Recon tests — the module is exercised WITHOUT any real network traffic.

A fake `requests` module is injected so we can assert that:
  * recon only contacts URLs that are explicitly in scope, and
  * it maps HTTP headers onto the unified Finding schema correctly.
"""

import sys
import types

import pytest

from core.scope import Scope
from modules.recon import ReconModule


class FakeResponse:
    def __init__(self, headers, text="", status_code=200):
        self.headers = headers
        self.text = text
        self.status_code = status_code


class FakeRequests:
    """Records every URL requested and returns canned responses."""

    def __init__(self):
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        if url.endswith("/robots.txt"):
            return FakeResponse({}, "User-agent: *\nDisallow: /admin\n", 200)
        return FakeResponse({"Server": "nginx", "X-Powered-By": "Express"}, "", 200)


@pytest.fixture
def fake_requests(monkeypatch):
    fake = FakeRequests()
    module = types.ModuleType("requests")
    module.get = fake.get
    monkeypatch.setitem(sys.modules, "requests", module)
    return fake


def web_scope():
    return Scope.from_dict({
        "engagement": "t",
        "authorized": True,
        "targets": [{
            "name": "web1",
            "type": "web",
            "hosts": ["localhost"],
            "urls": ["http://localhost:3000"],
        }],
    })


def test_recon_only_contacts_in_scope_urls(fake_requests):
    scope = web_scope()
    target = scope.get_target("web1")
    ReconModule().run(target, scope)
    for url in fake_requests.requested:
        assert url.startswith("http://localhost:3000")


def test_recon_reports_fingerprint_and_missing_headers(fake_requests):
    scope = web_scope()
    target = scope.get_target("web1")
    findings = ReconModule().run(target, scope)
    titles = [f.title for f in findings]
    assert any("fingerprint" in t.lower() for t in titles)
    assert any("content-security-policy" in t for t in titles)
    assert any("robots.txt" in t.lower() for t in titles)
    # Every finding is attributed to the authorized target + recon module.
    for f in findings:
        assert f.target == "web1"
        assert f.source_module == "recon"
