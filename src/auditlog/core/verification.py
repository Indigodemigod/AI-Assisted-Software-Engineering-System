"""Hash-chain verification (pure logic, no I/O).

Walk records in sequence order and check, per record, in this order:

1. ``SEQUENCE_GAP``       - sequence must be exactly ``previous + 1``
                            (detects deletions/reordering).
2. ``HASH_MISMATCH``      - recomputing the hash must equal the stored hash (detects edits to any
                            hashed field, including the payload commitments), and every stored
                            payload value must match its commitment (detects edited values).
3. ``PREV_HASH_MISMATCH`` - ``prevHash`` must equal the previous record's hash (an attacker who
                            edited a record *and* recomputed its hash is caught at the next one).

After the walk (chain checks take priority; these need the whole walk to be judged):

4. ``REDACTION_NOT_RECORDED`` - a payload field is missing (value erased) but the chain contains
                            no ``FIELD_REDACTED`` event authorizing it -> evidence was removed.
5. ``CHECKPOINT_NOT_ANCHORED`` - when verifying from an archive checkpoint, the chain must
                            contain a ``RETENTION_ARCHIVED`` event that matches the checkpoint,
                            so a forged checkpoint cannot hide deleted records.

Verification stops at the first chain violation and reports it.

Known limit: deleting the newest records (tail truncation) leaves a valid-looking chain; that
needs an externally stored head hash (see docs/02-architecture.md).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from auditlog.core.commitments import find_mismatched_field, redacted_fields
from auditlog.core.hashing import GENESIS_HASH, compute_hash, hashes_equal
from auditlog.core.records import FIELD_REDACTED, RETENTION_ARCHIVED
from auditlog.schemas.verification import VerifyResult, Violation


@dataclass(frozen=True)
class ChainAnchor:
    """Start verification just after an archived prefix (from a stored checkpoint)."""

    through_sequence: int
    through_hash: str


def _authorized_redactions(record: dict[str, Any]) -> set[tuple[int, str]]:
    payload = record["payload"]
    target = payload.get("targetSequence")
    fields = payload.get("fields")
    if not isinstance(target, int) or not isinstance(fields, list):
        return set()
    return {(target, f) for f in fields if isinstance(f, str)}


def _matches_anchor(record: dict[str, Any], anchor: ChainAnchor) -> bool:
    payload = record["payload"]
    return (
        payload.get("archivedThroughSequence") == anchor.through_sequence
        and isinstance(payload.get("archivedThroughHash"), str)
        and hashes_equal(payload["archivedThroughHash"], anchor.through_hash)
    )


def verify_records(
    records: Iterable[dict[str, Any]],
    hmac_key: bytes | None,
    anchor: ChainAnchor | None = None,
    scope: str = "live",
) -> VerifyResult:
    expected_sequence = 1 if anchor is None else anchor.through_sequence + 1
    expected_prev = GENESIS_HASH if anchor is None else anchor.through_hash
    checked = 0
    archived_through = None if anchor is None else anchor.through_sequence
    pending: list[tuple[int, str]] = []  # (sequence, field) that are missing a value
    authorized: set[tuple[int, str]] = set()
    anchor_found = anchor is None

    def fail(seq: int, violation: Violation, detail: str) -> VerifyResult:
        return VerifyResult(
            intact=False,
            recordsChecked=checked,
            scope=scope,
            archivedThroughSequence=archived_through,
            firstInvalidSequence=seq,
            violation=violation,
            detail=detail,
        )

    for record in records:
        seq = record["sequence"]

        if seq != expected_sequence:
            return fail(
                seq,
                Violation.SEQUENCE_GAP,
                f"expected sequence {expected_sequence} but found {seq}: "
                "a record is missing or out of order",
            )

        if not hashes_equal(compute_hash(record, hmac_key), record["hash"]):
            return fail(
                seq, Violation.HASH_MISMATCH, "record content does not match its stored hash"
            )

        bad_field = find_mismatched_field(
            record["payload"], record["payloadSalts"], record["payloadCommitments"]
        )
        if bad_field is not None:
            return fail(
                seq,
                Violation.HASH_MISMATCH,
                f"payload field '{bad_field}' does not match its commitment",
            )

        if not hashes_equal(record["prevHash"], expected_prev):
            return fail(
                seq,
                Violation.PREV_HASH_MISMATCH,
                "prevHash does not match the hash of the preceding record "
                "(the previous record was altered or replaced)",
            )

        for field in redacted_fields(record["payload"], record["payloadCommitments"]):
            pending.append((seq, field))
        if record["eventType"] == FIELD_REDACTED:
            authorized |= _authorized_redactions(record)
        if anchor is not None and record["eventType"] == RETENTION_ARCHIVED:
            anchor_found = anchor_found or _matches_anchor(record, anchor)

        expected_prev = record["hash"]
        expected_sequence += 1
        checked += 1

    for seq, field in pending:
        if (seq, field) not in authorized:
            return fail(
                seq,
                Violation.REDACTION_NOT_RECORDED,
                f"payload field '{field}' is missing and no FIELD_REDACTED event authorizes it",
            )

    if not anchor_found and anchor is not None:
        return fail(
            anchor.through_sequence + 1,
            Violation.CHECKPOINT_NOT_ANCHORED,
            "the archive checkpoint is not backed by a matching RETENTION_ARCHIVED event "
            "in the chain",
        )

    return VerifyResult(
        intact=True,
        recordsChecked=checked,
        scope=scope,
        archivedThroughSequence=archived_through,
        redactedFieldCount=len(pending),
        headHash=None if checked == 0 else expected_prev,
    )
