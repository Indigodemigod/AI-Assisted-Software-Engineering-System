"""Models for the retention endpoint."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class RetentionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retentionDays: int | None = Field(  # noqa: N815
        default=None,
        ge=0,
        le=36500,
        description="Archive records recorded more than this many days ago. "
        "Defaults to AUDIT_RETENTION_DAYS.",
    )


class RetentionResult(BaseModel):
    archivedCount: int  # noqa: N815
    cutoff: str
    archivedThroughSequence: int | None = None  # noqa: N815
    archivedThroughHash: str | None = None  # noqa: N815
    checkpointEventSequence: int | None = None  # noqa: N815
