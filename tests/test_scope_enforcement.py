"""Scope enforcement contract tests.

The platform must refuse to touch out-of-scope hosts. These tests pin the
hard-fail behaviour of ``Scope`` and ``ProgramScope`` so a regression that
silently scans an out-of-scope target is caught.
"""

import pytest

from scanner.core.scope import ProgramScope, Scope, ScopeError


def test_scope_allows_subdomains_of_allow_root():
    scope = Scope(allow=["example.com"], exclude=[])
    assert scope.is_in_scope("example.com")
    assert scope.is_in_scope("api.example.com")
    assert scope.is_in_scope("a.b.example.com")


def test_scope_rejects_unrelated_host():
    scope = Scope(allow=["example.com"], exclude=[])
    assert not scope.is_in_scope("evil.com")
    assert not scope.is_in_scope("notexample.com")


def test_scope_exclude_wins_over_allow():
    scope = Scope(allow=["example.com"], exclude=["staging.example.com"])
    assert scope.is_in_scope("api.example.com")
    assert not scope.is_in_scope("staging.example.com")


def test_scope_empty_allow_denies_everything():
    scope = Scope(allow=[], exclude=[])
    assert not scope.is_in_scope("example.com")
    assert not scope.is_in_scope("")


def test_scope_enforce_raises_on_out_of_scope():
    scope = Scope(allow=["example.com"], exclude=[])
    scope.enforce("api.example.com")  # no raise
    with pytest.raises(ScopeError):
        scope.enforce("evil.com")


def test_program_scope_deny_wins():
    rules = [
        {"kind": "allow", "target_type": "domain", "value": "example.com"},
        {"kind": "deny", "target_type": "subdomain", "value": "bad.example.com"},
    ]
    scope = ProgramScope.from_rules(rules)
    assert scope.is_in_scope("api.example.com")
    assert not scope.is_in_scope("bad.example.com")
    with pytest.raises(ScopeError):
        scope.enforce("bad.example.com")


def test_scope_from_config_normalizes_case_and_trailing_dot():
    scope = Scope.from_config({"scope": {"allow": ["Example.COM."],
                                         "exclude": ["Staging.Example.com"]}})
    assert scope.is_in_scope("api.example.com")
    assert not scope.is_in_scope("staging.example.com")