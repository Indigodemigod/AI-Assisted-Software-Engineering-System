from __future__ import annotations

from typing import Any

import pytest

from auditlog.core.access import has_purpose, validate_access_event


def _ok(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"accessType": "VIEW"}
    payload.update(overrides)
    return payload


def test_minimal_event_is_valid() -> None:
    validate_access_event("ACCOUNT", _ok())


def test_full_event_is_valid() -> None:
    validate_access_event(
        "ACCOUNT",
        _ok(fields=["balance", "address"], purpose="customer call #123", channel="branch-portal"),
    )


@pytest.mark.parametrize("access_type", ["VIEW", "SEARCH", "EXPORT"])
def test_all_access_types_are_accepted(access_type: str) -> None:
    validate_access_event("ACCOUNT", {"accessType": access_type})


def test_wrong_resource_type_is_rejected() -> None:
    with pytest.raises(ValueError, match="resourceType"):
        validate_access_event("CUSTOMER", _ok())


def test_missing_access_type_is_rejected() -> None:
    with pytest.raises(ValueError, match="accessType"):
        validate_access_event("ACCOUNT", {"purpose": "x"})


@pytest.mark.parametrize("bad", ["view", "DELETE", "", None, 1, ["VIEW"]])
def test_invalid_access_type_is_rejected(bad: Any) -> None:
    with pytest.raises(ValueError, match="accessType"):
        validate_access_event("ACCOUNT", {"accessType": bad})


def test_unknown_payload_field_is_rejected() -> None:
    with pytest.raises(ValueError, match="balance"):
        validate_access_event("ACCOUNT", _ok(balance=1000))


@pytest.mark.parametrize(
    "fields",
    ["balance", {"a": 1}, [""], ["  "], [1], [{"x": 1}], ["x" * 101], ["f"] * 101],
)
def test_invalid_fields_are_rejected(fields: Any) -> None:
    with pytest.raises(ValueError, match="fields"):
        validate_access_event("ACCOUNT", _ok(fields=fields))


@pytest.mark.parametrize("key", ["purpose", "channel"])
@pytest.mark.parametrize("bad", ["", "   ", 5, None, ["x"]])
def test_blank_or_non_string_text_is_rejected(key: str, bad: Any) -> None:
    with pytest.raises(ValueError, match=key):
        validate_access_event("ACCOUNT", _ok(**{key: bad}))


def test_too_long_purpose_is_rejected() -> None:
    with pytest.raises(ValueError, match="purpose"):
        validate_access_event("ACCOUNT", _ok(purpose="x" * 501))


def test_has_purpose() -> None:
    assert has_purpose({"purpose": "fraud review"})
    assert not has_purpose({})
    assert not has_purpose({"purpose": "   "})
    assert not has_purpose({"purpose": 3})
