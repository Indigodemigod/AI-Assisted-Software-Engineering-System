"""Redaction: erase sensitive payload values without breaking the hash chain.

The hashed data is the *commitments*, which stay. Only the value and its salt are deleted. The
action is recorded in the chain as a ``FIELD_REDACTED`` event so that verification can tell a
legitimate erasure from an attacker silently removing evidence.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from auditlog.core.hashing import format_timestamp
from auditlog.core.records import FIELD_REDACTED, RESERVED_EVENT_TYPES, build_record
from auditlog.errors import InvalidRequestError, NotFoundError
from auditlog.repositories.event_repository import ChainHead, EventRepository
from auditlog.schemas.redaction import RedactionRequest, RedactionResult


class RedactionService:
    def __init__(self, repository: EventRepository, hmac_key: bytes | None = None) -> None:
        self._repo = repository
        self._hmac_key = hmac_key

    def redact(self, request: RedactionRequest, now: datetime | None = None) -> RedactionResult:
        record = self._repo.get_record(request.sequence)
        if record is None:
            raise NotFoundError(f"no record with sequence {request.sequence}")
        if record["eventType"] in RESERVED_EVENT_TYPES:
            raise InvalidRequestError("service-generated events cannot be redacted")

        fields = sorted(set(request.fields))
        for field in fields:
            if field not in record["payload"]:
                raise InvalidRequestError(
                    f"field '{field}' is not present (unknown or already redacted)"
                )

        recorded = format_timestamp(now or datetime.now(UTC))

        def make_event(head: ChainHead | None) -> dict[str, Any]:
            return build_record(
                head=head,
                event_type=FIELD_REDACTED,
                actor_id=request.actorId,
                resource_type="AUDIT_EVENT",
                resource_id=str(request.sequence),
                payload={
                    "targetSequence": request.sequence,
                    "fields": fields,
                    "reason": request.reason,
                },
                occurred_at=None,
                recorded_at=recorded,
                hmac_key=self._hmac_key,
            )

        event = self._repo.redact(request.sequence, fields, make_event)
        return RedactionResult(
            redactedSequence=request.sequence,
            redactedFields=fields,
            auditEventSequence=event["sequence"],
            auditEventHash=event["hash"],
        )
