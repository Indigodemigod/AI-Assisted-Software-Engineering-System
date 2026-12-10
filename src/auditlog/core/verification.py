"""Hash-chain verification (pure logic, no I/O).

Walk every record in sequence order and check three things per record, in this order:

1. ``SEQUENCE_GAP``       - sequence must be exactly ``previous + 1``
                            (detects deletions/reordering).
2. ``HASH_MISMATCH``      - recomputing the hash over the stored content must equal the
                            stored hash (detects edits to any hashed field).
3. ``PREV_HASH_MISMATCH`` - ``prevHash`` must equal the previous record's hash (detects a
                            broken link, e.g. an attacker who edited a record *and*
                            recomputed its hash: the inconsistency then surfaces at the
                            next record).

Verification stops at the first violation and reports it.

Known limit: deleting the newest records (tail truncation) leaves a valid-looking chain; that
needs an externally stored head hash/checkpoint to detect (see docs/02-architecture.md).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from auditlog.core.hashing import GENESIS_HASH, compute_hash, hashes_equal
from auditlog.schemas.verification import VerifyResult, Violation


def verify_records(records: Iterable[dict[str, Any]], hmac_key: bytes | None) -> VerifyResult:
    expected_sequence = 1
    expected_prev = GENESIS_HASH
    checked = 0

    for record in records:
        seq = record["sequence"]

        if seq != expected_sequence:
            return VerifyResult(
                intact=False,
                recordsChecked=checked,
                firstInvalidSequence=seq,
                violation=Violation.SEQUENCE_GAP,
                detail=f"expected sequence {expected_sequence} but found {seq}: "
                "a record is missing or out of order",
            )

        recomputed = compute_hash(record, hmac_key)
        if not hashes_equal(recomputed, record["hash"]):
            return VerifyResult(
                intact=False,
                recordsChecked=checked,
                firstInvalidSequence=seq,
                violation=Violation.HASH_MISMATCH,
                detail="record content does not match its stored hash",
            )

        if not hashes_equal(record["prevHash"], expected_prev):
            return VerifyResult(
                intact=False,
                recordsChecked=checked,
                firstInvalidSequence=seq,
                violation=Violation.PREV_HASH_MISMATCH,
                detail="prevHash does not match the hash of the preceding record "
                "(the previous record was altered or replaced)",
            )

        expected_prev = record["hash"]
        expected_sequence += 1
        checked += 1

    return VerifyResult(
        intact=True,
        recordsChecked=checked,
        headHash=None if checked == 0 else expected_prev,
    )
