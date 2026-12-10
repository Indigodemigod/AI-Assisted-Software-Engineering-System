"""Models for the redaction endpoint."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RedactionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sequence: int = Field(ge=1, description="Sequence number of the record to redact.")
    fields: list[str] = Field(
        min_length=1, max_length=50, description="Top-level payload fields whose values to erase."
    )
    reason: str = Field(min_length=1, max_length=500, examples=["GDPR erasure request #1234"])
    actorId: str = Field(min_length=1, max_length=200, description="Who requests the redaction.")  # noqa: N815


class RedactionResult(BaseModel):
    redactedSequence: int  # noqa: N815
    redactedFields: list[str]  # noqa: N815
    auditEventSequence: int  # noqa: N815 - the FIELD_REDACTED event that records this action
    auditEventHash: str  # noqa: N815
