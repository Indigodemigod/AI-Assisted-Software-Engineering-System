"""Unit tests for the pure verification logic (no database, no HTTP)."""

from __future__ import annotations

from typing import Any

from auditlog.core.hashing import compute_hash
from auditlog.core.records import build_record
from auditlog.core.verification import ChainAnchor, verify_records
from auditlog.schemas.verification import Violation

NOW = "2026-01-01T00:00:00.000000Z"


def _next(
    chain: list[dict[str, Any]],
    payload: dict[str, Any] | None = None,
    event_type: str = "T",
) -> dict[str, Any]:
    head = (chain[-1]["sequence"], chain[-1]["hash"]) if chain else None
    return build_record(
        head=head,
        event_type=event_type,
        actor_id="a",
        resource_type="R",
        resource_id="r",
        payload=payload if payload is not None else {"n": len(chain) + 1},
        occurred_at=None,
        recorded_at=NOW,
        hmac_key=None,
    )


def _chain(n: int) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    for _ in range(n):
        chain.append(_next(chain))
    return chain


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


def test_edited_payload_value_is_caught_by_its_commitment() -> None:
    records = _chain(3)
    records[1]["payload"]["n"] = 999
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (2, Violation.HASH_MISMATCH)
    assert "commitment" in (result.detail or "")


def test_injected_payload_field_is_detected() -> None:
    records = _chain(2)
    records[0]["payload"]["extra"] = "x"
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (1, Violation.HASH_MISMATCH)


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


# ------------------------------------------------------------------------------ redaction
def _redact(record: dict[str, Any], field: str) -> None:
    """What the repository does: drop the value and its salt, leave the commitment."""
    del record["payload"][field]
    del record["payloadSalts"][field]
    record["redactedFields"] = [field]


def test_redaction_without_an_authorizing_event_is_flagged() -> None:
    records = [_next([], {"account": "123", "note": "x"})]
    _redact(records[0], "account")
    result = verify_records(records, None)
    assert (result.firstInvalidSequence, result.violation) == (
        1,
        Violation.REDACTION_NOT_RECORDED,
    )


def test_redaction_with_authorizing_event_keeps_chain_valid() -> None:
    chain = [_next([], {"account": "123", "note": "x"})]
    chain.append(
        _next(
            chain,
            {"targetSequence": 1, "fields": ["account"], "reason": "gdpr"},
            event_type="FIELD_REDACTED",
        )
    )
    _redact(chain[0], "account")
    result = verify_records(chain, None)
    assert result.intact is True
    assert result.redactedFieldCount == 1


def test_redaction_authorizing_a_different_field_is_not_enough() -> None:
    chain = [_next([], {"account": "123", "note": "x"})]
    chain.append(
        _next(chain, {"targetSequence": 1, "fields": ["note"], "reason": "r"}, "FIELD_REDACTED")
    )
    _redact(chain[0], "account")
    assert verify_records(chain, None).violation == Violation.REDACTION_NOT_RECORDED


# ------------------------------------------------------------------------------ checkpoint
def _archived_chain() -> tuple[list[dict[str, Any]], ChainAnchor]:
    """Records 1-3 archived; the live part is [4 (RETENTION_ARCHIVED event), 5]."""
    chain = _chain(3)
    anchor = ChainAnchor(3, chain[2]["hash"])
    chain.append(
        _next(
            chain,
            {"archivedThroughSequence": 3, "archivedThroughHash": chain[2]["hash"]},
            "RETENTION_ARCHIVED",
        )
    )
    chain.append(_next(chain))
    return chain, anchor


def test_verification_from_a_checkpoint_does_not_flag_archived_records() -> None:
    chain, anchor = _archived_chain()
    result = verify_records(chain[3:], None, anchor=anchor)
    assert result.intact is True
    assert result.recordsChecked == 2
    assert result.archivedThroughSequence == 3


def test_checkpoint_without_matching_chain_event_is_rejected() -> None:
    chain, anchor = _archived_chain()
    plain = _next(chain[:3], {"n": 4})  # links correctly to record 3 but is not an archive event
    result = verify_records([plain], None, anchor=anchor)
    assert result.violation == Violation.CHECKPOINT_NOT_ANCHORED


def test_live_record_not_linking_to_checkpoint_hash_is_detected() -> None:
    chain, anchor = _archived_chain()
    wrong = ChainAnchor(3, "f" * 64)
    result = verify_records(chain[3:], None, anchor=wrong)
    assert result.violation == Violation.PREV_HASH_MISMATCH
    assert anchor.through_sequence == 3
