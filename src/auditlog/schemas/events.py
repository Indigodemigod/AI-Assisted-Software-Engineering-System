"""Request/response models for the event endpoints."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_PAYLOAD_DEPTH = 10


def _check_json(value: Any, depth: int = 0) -> None:
    """Reject values that cannot be canonically hashed (NaN/Infinity) or are too deep."""
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValueError(f"payload nesting deeper than {MAX_PAYLOAD_DEPTH} levels")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("payload must not contain NaN or Infinity")
    if isinstance(value, dict):
        for item in value.values():
            _check_json(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json(item, depth + 1)


class AuditEventIn(BaseModel):
    """Body of ``POST /audit/events``."""

    model_config = ConfigDict(extra="forbid")

    eventType: str = Field(min_length=1, max_length=100, examples=["USER_LOGIN"])  # noqa: N815
    actorId: str = Field(min_length=1, max_length=200, examples=["user-42"])  # noqa: N815
    resourceType: str = Field(min_length=1, max_length=100, examples=["ACCOUNT"])  # noqa: N815
    resourceId: str = Field(min_length=1, max_length=200, examples=["acct-1001"])  # noqa: N815
    payload: dict[str, Any] = Field(default_factory=dict)
    occurredAt: datetime | None = Field(  # noqa: N815
        default=None,
        description="When the event happened (timezone required). Defaults to the server time.",
    )

    @field_validator("payload")
    @classmethod
    def _payload_ok(cls, value: dict[str, Any]) -> dict[str, Any]:
        _check_json(value)
        return value

    @field_validator("occurredAt")
    @classmethod
    def _tz_required(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("occurredAt must include a timezone offset, e.g. 2026-01-01T10:00:00Z")
        return value


class AuditEventOut(BaseModel):
    """A stored record as returned by the API."""

    hashVersion: int  # noqa: N815
    sequence: int
    eventId: str  # noqa: N815
    eventType: str  # noqa: N815
    actorId: str  # noqa: N815
    resourceType: str  # noqa: N815
    resourceId: str  # noqa: N815
    payload: dict[str, Any]
    payloadCommitments: dict[str, str]  # noqa: N815 - what the record hash actually covers
    redactedFields: list[str] = Field(default_factory=list)  # noqa: N815 - values erased
    occurredAt: str  # noqa: N815
    recordedAt: str  # noqa: N815
    prevHash: str  # noqa: N815
    hash: str


class EventPage(BaseModel):
    items: list[AuditEventOut]
    nextCursor: str | None = None  # noqa: N815
