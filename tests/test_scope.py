"""Scope enforcement tests. No network is touched."""

import pytest

from core.scope import Scope, ScopeError, TargetType


BASE = {
    "engagement": "unit-test",
    "authorized": True,
    "targets": [
        {
            "name": "web1",
            "type": "web",
            "hosts": ["localhost", "127.0.0.1"],
            "urls": ["http://localhost:3000"],
        },
        {
            "name": "net1",
            "type": "network",
            "hosts": ["10.10.0.0/24", "127.0.0.1"],
        },
    ],
}


def make(overrides=None):
    data = dict(BASE)
    if overrides:
        data = {**BASE, **overrides}
    return Scope.from_dict(data)


def test_authorized_target_resolves():
    scope = make()
    target = scope.authorize("web1")
    assert target.name == "web1"
    assert target.type == TargetType.WEB


def test_unknown_target_is_rejected():
    scope = make()
    with pytest.raises(ScopeError):
        scope.authorize("does-not-exist")


def test_unauthorized_scope_fails_closed():
    scope = make({"authorized": False})
    assert scope.is_authorized("web1") is False
    with pytest.raises(ScopeError):
        scope.authorize("web1")


def test_url_in_scope():
    scope = make()
    assert scope.is_authorized("web1", "http://localhost:3000/login") is True


def test_url_out_of_scope_rejected():
    scope = make()
    assert scope.is_authorized("web1", "http://evil.example.com/") is False
    with pytest.raises(ScopeError):
        scope.authorize("web1", "http://evil.example.com/")


def test_host_in_scope():
    scope = make()
    assert scope.is_authorized("web1", "127.0.0.1") is True


def test_cidr_match_for_network_target():
    scope = make()
    assert scope.is_authorized("net1", "10.10.0.42") is True
    assert scope.is_authorized("net1", "192.168.1.1") is False


def test_invalid_target_type_rejected():
    with pytest.raises(ScopeError):
        Scope.from_dict({
            "authorized": True,
            "targets": [{"name": "x", "type": "quantum"}],
        })


def test_duplicate_target_rejected():
    with pytest.raises(ScopeError):
        Scope.from_dict({
            "authorized": True,
            "targets": [
                {"name": "dup", "type": "web"},
                {"name": "dup", "type": "web"},
            ],
        })
