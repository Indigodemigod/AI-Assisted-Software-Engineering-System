"""Per-field salted commitments: the mechanism that makes redaction compatible with the chain.

Idea
----
For every top-level payload field ``k`` with value ``v`` we store a random salt ``s_k`` and a
commitment ``c_k = SHA-256(s_k ":" canonical_json(v))``. The record hash covers the commitments
(``payloadCommitments``), *not* the raw values.

* Normal verification recomputes ``c_k`` from the stored value + salt and compares it to the
  hashed commitment, so editing a value is detected exactly like before.
* Redaction deletes the value and its salt but keeps ``c_k``. The record hash is unchanged, so
  the chain stays valid, and without the salt the value cannot be recovered or brute-forced
  from ``c_k`` (a plain unsalted hash of an account number could be guessed offline).

Limits (see docs/03-scenario-b-design.md): only top-level fields are individually redactable, and
field *names* and the fact that a field existed remain visible.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from auditlog.core.hashing import canonical_json, hashes_equal

SALT_BYTES = 16  # 128 bits of randomness per field


def new_salt() -> str:
    return secrets.token_hex(SALT_BYTES)


def commit(salt: str, value: Any) -> str:
    """Commitment to one field value."""
    return hashlib.sha256(salt.encode("utf-8") + b":" + canonical_json(value)).hexdigest()


def commit_payload(payload: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Return ``(salts, commitments)`` for every top-level field of ``payload``."""
    salts = {key: new_salt() for key in payload}
    commitments = {key: commit(salts[key], value) for key, value in payload.items()}
    return salts, commitments


def find_mismatched_field(
    payload: dict[str, Any], salts: dict[str, str], commitments: dict[str, str]
) -> str | None:
    """Return the first field whose stored value does not match its commitment, else ``None``.

    A field that is present in ``payload`` but has no commitment (an injected field) also counts.
    Fields that were redacted (absent from ``payload``) are not checked here.
    """
    for key, value in payload.items():
        if key not in commitments or key not in salts:
            return key
        if not hashes_equal(commit(salts[key], value), commitments[key]):
            return key
    return None


def redacted_fields(payload: dict[str, Any], commitments: dict[str, str]) -> list[str]:
    """Fields that still have a commitment but no stored value."""
    return sorted(set(commitments) - set(payload))
