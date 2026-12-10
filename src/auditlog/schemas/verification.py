"""Response models for chain verification."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class Violation(StrEnum):
    HASH_MISMATCH = "HASH_MISMATCH"  # record content no longer matches its stored hash
    PREV_HASH_MISMATCH = "PREV_HASH_MISMATCH"  # link to the previous record is broken
    SEQUENCE_GAP = "SEQUENCE_GAP"  # a record is missing (deleted) or out of order


class VerifyResult(BaseModel):
    intact: bool
    recordsChecked: int  # noqa: N815
    headHash: str | None = None  # noqa: N815
    firstInvalidSequence: int | None = None  # noqa: N815
    violation: Violation | None = None
    detail: str | None = None
