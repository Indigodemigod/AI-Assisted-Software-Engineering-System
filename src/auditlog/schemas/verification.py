"""Response models for chain verification."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class Violation(StrEnum):
    HASH_MISMATCH = "HASH_MISMATCH"  # record content no longer matches its stored hash
    PREV_HASH_MISMATCH = "PREV_HASH_MISMATCH"  # link to the previous record is broken
    SEQUENCE_GAP = "SEQUENCE_GAP"  # a record is missing (deleted) or out of order
    REDACTION_NOT_RECORDED = "REDACTION_NOT_RECORDED"  # value erased without a FIELD_REDACTED event
    CHECKPOINT_NOT_ANCHORED = "CHECKPOINT_NOT_ANCHORED"  # archive checkpoint not backed by chain


class VerifyResult(BaseModel):
    intact: bool
    recordsChecked: int  # noqa: N815
    scope: str = "live"  # "live" = from the archive checkpoint, "full" = from genesis
    archivedThroughSequence: int | None = None  # noqa: N815
    redactedFieldCount: int = 0  # noqa: N815
    headHash: str | None = None  # noqa: N815
    firstInvalidSequence: int | None = None  # noqa: N815
    violation: Violation | None = None
    detail: str | None = None
