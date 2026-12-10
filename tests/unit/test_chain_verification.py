"""Unit tests for the pure verification logic (no database, no HTTP)."""

from __future__ import annotations

from typing import Any

from auditlog.core.hashing import GENESIS_HASH, compute_hash
from auditlog.core.verification import verify_records
from auditlog.schemas.verification import Violation


def _chain(n: int) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev = GENESIS_HASH
    for seq in range(1, n + 1):
        rec: dict[str, Any] = {
            "hashVersion": 1,
            "sequence": seq,
            "eventId": f"e{seq}",
            "eventType": "T",
            "actorId": "a",
            "resourceType": "R",
            "resourceId": "r",
            "payload": {"n": seq},
            "occurredAt": "2026-01-01T00:00:00.000000Z",
            "recordedAt": "2026-01-01T00:00:00.000000Z",
            "prevHash": prev,
        }
        rec["hash"] = compute_hash(rec)
        prev = rec["hash"]
        records.append(rec)
    return records


def test_valid_chain_is_intact() -> None:
    result = verify_records(_chain(4), None)
    assert result.intact is True
    assert result.recordsChecked == 4


def test_empty_chain_is_intact() -> None:
    assert verify_records([], None).intact is True


def test_edited_record_reports_hash_mismatch() -> None:
    records = _chain(3)
    records[1]["actorId"] = "mallory"
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (2, Violation.HASH_MISMATCH)


def test_edit_with_recomputed_hash_reports_broken_link_at_next_record() -> None:
    records = _chain(3)
    records[0]["actorId"] = "mallory"
    records[0]["hash"] = compute_hash(records[0])
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (2, Violation.PREV_HASH_MISMATCH)


def test_missing_record_reports_sequence_gap() -> None:
    records = _chain(4)
    del records[1]
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (3, Violation.SEQUENCE_GAP)
