from __future__ import annotations

from auditlog.core.commitments import (
    commit,
    commit_payload,
    find_mismatched_field,
    new_salt,
    redacted_fields,
)


def test_salts_are_random_and_128_bit() -> None:
    a, b = new_salt(), new_salt()
    assert a != b
    assert len(a) == 32  # 16 bytes hex


def test_same_value_gets_different_commitments_with_different_salts() -> None:
    """Why salting matters: two equal account numbers must not look equal."""
    assert commit(new_salt(), "123-456") != commit(new_salt(), "123-456")


def test_commitment_does_not_reveal_a_guessable_value_without_the_salt() -> None:
    import hashlib

    salts, commitments = commit_payload({"account": "123456"})
    unsalted_guess = hashlib.sha256(b"123456").hexdigest()
    assert commitments["account"] != unsalted_guess
    assert salts["account"] not in commitments["account"]


def test_matching_payload_has_no_mismatch() -> None:
    payload = {"a": 1, "b": {"nested": [1, 2]}}
    salts, commitments = commit_payload(payload)
    assert find_mismatched_field(payload, salts, commitments) is None


def test_edited_value_is_found() -> None:
    payload = {"a": 1, "b": 2}
    salts, commitments = commit_payload(payload)
    payload["b"] = 3
    assert find_mismatched_field(payload, salts, commitments) == "b"


def test_injected_field_is_found() -> None:
    payload = {"a": 1}
    salts, commitments = commit_payload(payload)
    assert find_mismatched_field({**payload, "evil": 1}, salts, commitments) == "evil"


def test_redacted_fields_are_those_with_commitment_but_no_value() -> None:
    payload = {"a": 1, "b": 2}
    _, commitments = commit_payload(payload)
    assert redacted_fields({"a": 1}, commitments) == ["b"]
    assert redacted_fields(payload, commitments) == []
