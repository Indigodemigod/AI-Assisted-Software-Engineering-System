"""Response models for the compliance report (Scenario C)."""

# ruff: noqa: N815  (camelCase field names are the public JSON contract, as in the other schemas)

from __future__ import annotations

from pydantic import BaseModel, Field

from auditlog.schemas.verification import VerifyResult


class AccessEntry(BaseModel):
    """One access to the account."""

    sequence: int
    eventId: str
    actorId: str
    accessType: str
    fields: list[str] = Field(default_factory=list)
    purpose: str | None = None
    channel: str | None = None
    occurredAt: str


class ActorAccessSummary(BaseModel):
    """What one person/system did to the account in the period."""

    actorId: str
    count: int
    byType: dict[str, int]
    firstAccessAt: str
    lastAccessAt: str


class AccountAccessReport(BaseModel):
    accountId: str
    periodFrom: str | None = None  # inclusive
    periodTo: str | None = None  # exclusive
    generatedAt: str
    requestedBy: str
    reportEventSequence: int  # the REPORT_GENERATED event that records this very run
    totalAccesses: int
    byAccessType: dict[str, int]
    byActor: list[ActorAccessSummary]
    accessesWithoutPurpose: int
    withoutPurposeSequences: list[int]
    accesses: list[AccessEntry]
    listsTruncated: bool = False  # counts are always complete; only the two lists are capped
    integrity: VerifyResult  # full-chain verification at report time (live + archived records)
