from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from auditlog.core.hashing import (
    GENESIS_HASH,
    canonical_json,
    compute_hash,
    format_timestamp,
)


def _record(**overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "hashVersion": 2,
        "sequence": 1,
        "eventId": "e1",
        "eventType": "USER_LOGIN",
        "actorId": "u1",
        "resourceType": "ACCOUNT",
        "resourceId": "a1",
        "payloadCommitments": {"b": "c1", "a": "c2"},
        "occurredAt": "2026-01-01T00:00:00.000000Z",
        "recordedAt": "2026-01-01T00:00:01.000000Z",
        "prevHash": GENESIS_HASH,
    }
    rec.update(overrides)
    return rec


def test_canonical_json_is_key_order_independent_and_compact() -> None:
    assert canonical_json({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


def test_canonical_json_rejects_nan() -> None:
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def test_hash_is_deterministic_and_64_hex_chars() -> None:
    h1 = compute_hash(_record())
    h2 = compute_hash(_record(payloadCommitments={"a": "c2", "b": "c1"}))  # other key order
    assert h1 == h2
    assert len(h1) == 64


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sequence", 2),
        ("eventId", "e2"),
        ("eventType", "OTHER"),
        ("actorId", "u2"),
        ("resourceType", "OTHER"),
        ("resourceId", "a2"),
        ("payloadCommitments", {"a": "other", "b": "c1"}),
        ("occurredAt", "2026-01-02T00:00:00.000000Z"),
        ("recordedAt", "2026-01-02T00:00:01.000000Z"),
        ("prevHash", "1" * 64),
    ],
)
def test_changing_any_hashed_field_changes_the_hash(field: str, value: Any) -> None:
    assert compute_hash(_record()) != compute_hash(_record(**{field: value}))


def test_no_delimiter_ambiguity_between_adjacent_fields() -> None:
    a = compute_hash(_record(actorId="ab", resourceType="c"))
    b = compute_hash(_record(actorId="a", resourceType="bc"))
    assert a != b


def test_hmac_key_changes_hash_and_depends_on_key() -> None:
    plain = compute_hash(_record())
    k1 = compute_hash(_record(), b"key-one")
    k2 = compute_hash(_record(), b"key-two")
    assert len({plain, k1, k2}) == 3


def test_extra_keys_such_as_stored_hash_are_ignored() -> None:
    rec = _record()
    assert compute_hash(rec) == compute_hash({**rec, "hash": "whatever"})


def test_format_timestamp_normalizes_to_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    local = datetime(2026, 1, 1, 5, 30, tzinfo=ist)
    assert format_timestamp(local) == "2026-01-01T00:00:00.000000Z"


def test_format_timestamp_rejects_naive() -> None:
    with pytest.raises(ValueError):
        format_timestamp(datetime(2026, 1, 1))  # noqa: DTZ001
