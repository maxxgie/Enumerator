"""Tests for scanner.platform.infra.production_hardening.SecretManager."""

from __future__ import annotations


import pytest

from scanner.platform.infra.production_hardening import SecretManager, create_secret_manager


def _make_manager(master_key=None):
    return create_secret_manager(master_key=master_key)


@pytest.fixture
def manager_with_key():
    return _make_manager(master_key="test-master-key-12345")


def test_store_and_retrieve_with_key(manager_with_key):
    secret_name = "db_password"
    secret_value = "s3cr3tP@ssw0rd"

    assert manager_with_key.store(secret_name, secret_value) is True
    retrieved = manager_with_key.retrieve(secret_name)
    assert retrieved == secret_value, f"Expected {secret_value!r}, got {retrieved!r}"


def test_store_and_retrieve_without_key():
    m = _make_manager()  # no master key -> ephemeral

    secret_name = "api_token"
    secret_value = "tok_xyz789"

    assert m.store(secret_name, secret_value) is True
    retrieved = m.retrieve(secret_name)
    assert retrieved == secret_value, f"Expected {secret_value!r}, got {retrieved!r}"


def test_exists_and_list_names(manager_with_key):
    assert manager_with_key.exists("nonexistent") is False

    manager_with_key.store("secret_a", "value_a")
    manager_with_key.store("secret_b", "value_b")

    names = manager_with_key.list_names()
    assert "secret_a" in names
    assert "secret_b" in names
    assert "nonexistent" not in names


def test_delete_secret(manager_with_key):
    assert manager_with_key.delete("missing") is False

    manager_with_key.store("to_delete", "temp")
    assert manager_with_key.exists("to_delete") is True
    assert manager_with_key.delete("to_delete") is True
    assert manager_with_key.exists("to_delete") is False
    assert manager_with_key.delete("to_delete") is False


def test_mask_sensitive_value():
    assert SecretManager.mask("longsecret") == "long******"
    assert SecretManager.mask("ab") == "***"
    assert SecretManager.mask("") == "***"


def test_redact_from_text(manager_with_key):
    manager_with_key.store("db_credentials", "postgres://user:pass@host")
    text = "Connection string: postgres://user:pass@host"
    result = manager_with_key.redact_from_text(text)
    assert "[REDACTED:db_credentials]" in result


def test_access_logging(manager_with_key):
    manager_with_key.store("log_test", "value")
    manager_with_key.retrieve("log_test")

    log = manager_with_key.get_access_log(limit=10)
    assert len(log) >= 2
    action_names = {entry["action"] for entry in log}
    assert "store" in action_names
    assert "retrieve" in action_names


def test_round_trip_different_keys():
    key1 = "key-first"
    key2 = "key-second"

    m1 = _make_manager(master_key=key1)
    m2 = _make_manager(master_key=key2)

    m1.store("cross_key_secret", "should_not_work_with_other_key")
    result = m2.retrieve("cross_key_secret")
    assert result is None, "Retrieving with different key should fail"


def test_retrieve_missing_secret(manager_with_key):
    assert manager_with_key.retrieve("missing") is None


def test_list_names_empty(manager_with_key):
    assert manager_with_key.list_names() == []


def test_exists_false_when_empty(manager_with_key):
    assert manager_with_key.exists("anything") is False
