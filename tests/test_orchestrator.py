"""Orchestrator ordering + scope-gating tests. No network is touched."""

import pytest

from core.finding import Finding, OwaspCategory, Severity
from core.module_base import Module
from core.orchestrator import Orchestrator
from core.scope import Scope, ScopeError, Target, TargetType


class RecordingModule(Module):
    name = "rec"
    supported_types = (TargetType.WEB,)

    def __init__(self, calls):
        super().__init__()
        self.calls = calls

    def run(self, target: Target, scope: Scope):
        self.calls.append((self.name, target.name))
        return [Finding(
            title="x", severity=Severity.INFO,
            owasp_category=OwaspCategory.UNMAPPED,
            target=target.name, source_module=self.name,
        )]


class NetworkOnlyModule(RecordingModule):
    name = "net-only"
    supported_types = (TargetType.NETWORK,)


def make_scope(authorized=True):
    return Scope.from_dict({
        "engagement": "t",
        "authorized": authorized,
        "targets": [{"name": "web1", "type": "web", "hosts": ["localhost"]}],
    })


def test_runs_module_for_supported_target():
    calls = []
    scope = make_scope()
    orch = Orchestrator(scope, [RecordingModule(calls)])
    results = orch.run(["web1"])
    assert calls == [("rec", "web1")]
    assert len(results["web1"]) == 1


def test_skips_module_for_unsupported_type():
    calls = []
    scope = make_scope()
    orch = Orchestrator(scope, [NetworkOnlyModule(calls)])
    orch.run(["web1"])
    assert calls == []  # network-only module skipped for a web target


def test_out_of_scope_target_raises():
    scope = make_scope()
    orch = Orchestrator(scope, [RecordingModule([])])
    with pytest.raises(ScopeError):
        orch.run_target("not-in-scope")


def test_unauthorized_scope_blocks_everything():
    scope = make_scope(authorized=False)
    orch = Orchestrator(scope, [RecordingModule([])])
    with pytest.raises(ScopeError):
        orch.run_target("web1")


def test_run_all_targets_when_none_specified():
    calls = []
    scope = make_scope()
    orch = Orchestrator(scope, [RecordingModule(calls)])
    results = orch.run()
    assert set(results) == {"web1"}
