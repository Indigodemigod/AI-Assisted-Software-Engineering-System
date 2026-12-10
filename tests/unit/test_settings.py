from __future__ import annotations

import pytest

from auditlog.config.settings import DEFAULT_DB_PATH, Settings


def test_defaults_when_environment_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_DB_PATH", raising=False)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    settings = Settings.from_env()
    assert settings.db_path == DEFAULT_DB_PATH
    assert settings.hmac_key is None


def test_values_are_read_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_DB_PATH", "custom.db")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "secret")
    settings = Settings.from_env()
    assert settings.db_path == "custom.db"
    assert settings.hmac_key == b"secret"
