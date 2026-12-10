"""Canonical serialization and hashing of audit records.

This module is pure (no I/O) so the tamper-evidence logic can be tested in isolation.

Design notes
------------
* The hashed input is the *canonical JSON* of a record: keys sorted, no whitespace, UTF-8.
  JSON (rather than delimiter-joined strings) avoids ambiguity such as
  ``("ab", "c")`` vs ``("a", "bc")``.
* ``hash = SHA-256(canonical)``; if an HMAC key is configured it is
  ``HMAC-SHA-256(key, canonical)``. With HMAC an attacker who can write to the database
  but does not hold the key cannot recompute a consistent chain.
* ``hashVersion`` is part of the hashed content so the scheme can evolve without ambiguity.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any

# Version 2: the payload is hashed through per-field salted commitments (``payloadCommitments``)
# instead of the raw payload, so individual values can be redacted without breaking the chain.
# (Version 1 hashed the raw payload; this prototype has no v1 data to migrate.)
HASH_VERSION = 2
GENESIS_HASH = "0" * 64
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

# Fields that make up a record's hashed content (order is irrelevant: keys are sorted).
HASHED_FIELDS = (
    "hashVersion",
    "sequence",
    "eventId",
    "eventType",
    "actorId",
    "resourceType",
    "resourceId",
    "payloadCommitments",
    "occurredAt",
    "recordedAt",
    "prevHash",
)


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON encoding. NaN/Infinity are rejected (not valid JSON)."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def format_timestamp(value: datetime) -> str:
    """Normalize a timezone-aware datetime to the fixed UTC string format used everywhere."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone offset")
    return value.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def compute_hash(record: dict[str, Any], hmac_key: bytes | None = None) -> str:
    """Compute the hash of a record's content.

    ``record`` must contain every field in ``HASHED_FIELDS``; extra keys (e.g. the stored
    ``hash`` itself) are ignored so a stored row can be passed in directly.
    """
    content = {name: record[name] for name in HASHED_FIELDS}
    data = canonical_json(content)
    if hmac_key:
        return hmac.new(hmac_key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def hashes_equal(a: str, b: str) -> bool:
    """Constant-time comparison of two hex digests."""
    return hmac.compare_digest(a, b)
