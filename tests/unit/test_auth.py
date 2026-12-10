from __future__ import annotations

import pytest

from auditlog.config.settings import Settings
from auditlog.core.auth import find_auditor, parse_auditor_tokens, token_matches

# ------------------------------------------------------------------ token_matches


def test_token_matches_only_the_exact_token() -> None:
    assert token_matches("secret", "secret")
    assert not token_matches("secret", "secret ")
    assert not token_matches("secret", "Secret")
    assert not token_matches("secret", "")
    assert not token_matches("secret", None)


def test_token_matches_handles_non_ascii() -> None:
    assert token_matches("sécret-ü", "sécret-ü")
    assert not token_matches("sécret-ü", "secret-u")


# ------------------------------------------------------------------ find_auditor


def test_find_auditor_returns_the_owner_of_the_token() -> None:
    tokens = {"sec": "tok-1", "internal": "tok-2"}
    assert find_auditor(tokens, "tok-1") == "sec"
    assert find_auditor(tokens, "tok-2") == "internal"


def test_find_auditor_rejects_unknown_missing_and_empty_config() -> None:
    assert find_auditor({"sec": "tok-1"}, "nope") is None
    assert find_auditor({"sec": "tok-1"}, None) is None
    assert find_auditor({}, "tok-1") is None


# ------------------------------------------------------------------ parsing


def test_parse_empty_values() -> None:
    assert parse_auditor_tokens(None) == {}
    assert parse_auditor_tokens("") == {}
    assert parse_auditor_tokens(" , ") == {}


def test_parse_several_entries_and_trims_spaces() -> None:
    assert parse_auditor_tokens("sec:tok-1, internal : tok-2 ") == {
        "sec": "tok-1",
        "internal": "tok-2",
    }


def test_parse_keeps_colons_inside_the_token() -> None:
    assert parse_auditor_tokens("sec:abc:def") == {"sec": "abc:def"}


@pytest.mark.parametrize("raw", ["justaname", ":token", "name:", "name: "])
def test_parse_rejects_malformed_entries(raw: str) -> None:
    with pytest.raises(ValueError, match="name:token"):
        parse_auditor_tokens(raw)


def test_parse_rejects_duplicate_names() -> None:
    with pytest.raises(ValueError, match="twice"):
        parse_auditor_tokens("sec:a,sec:b")


def test_parse_rejects_shared_tokens() -> None:
    with pytest.raises(ValueError, match="own"):
        parse_auditor_tokens("sec:same,internal:same")


def test_parse_errors_never_echo_a_token() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_auditor_tokens("sec:very-secret-value,internal:very-secret-value")
    assert "very-secret-value" not in str(excinfo.value)


# ------------------------------------------------------------------ Settings


def test_settings_read_the_new_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_WRITER_TOKEN", "w")
    monkeypatch.setenv("AUDIT_AUDITOR_TOKENS", "sec:a,internal:b")
    monkeypatch.setenv("AUDIT_ADMIN_TOKEN", "adm")
    settings = Settings.from_env()
    assert settings.writer_token == "w"
    assert settings.auditor_tokens == {"sec": "a", "internal": "b"}
    assert settings.admin_token == "adm"


def test_settings_default_to_every_role_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AUDIT_WRITER_TOKEN", "AUDIT_AUDITOR_TOKENS", "AUDIT_ADMIN_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.writer_token is None
    assert settings.auditor_tokens == {}
    assert settings.admin_token is None


def test_settings_reject_a_token_shared_between_roles() -> None:
    with pytest.raises(ValueError, match="different"):
        Settings(admin_token="same", writer_token="same")
    with pytest.raises(ValueError, match="different"):
        Settings(writer_token="same", auditor_tokens={"sec": "same"})


def test_settings_bad_auditor_config_fails_at_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_AUDITOR_TOKENS", "oops")
    with pytest.raises(ValueError, match="name:token"):
        Settings.from_env()
