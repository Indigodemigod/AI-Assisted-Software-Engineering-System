"""Business logic for writing and querying audit events."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from auditlog.core.hashing import (
    GENESIS_HASH,
    HASH_VERSION,
    canonical_json,
    compute_hash,
    format_timestamp,
)
from auditlog.errors import InvalidQueryError
from auditlog.repositories.event_repository import ChainHead, EventRepository
from auditlog.schemas.events import AuditEventIn, AuditEventOut, EventPage

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50


class EventService:
    def __init__(self, repository: EventRepository, hmac_key: bytes | None = None) -> None:
        self._repo = repository
        self._hmac_key = hmac_key

    # ------------------------------------------------------------------- write
    def write_event(self, event: AuditEventIn, now: datetime | None = None) -> dict[str, Any]:
        """Append an event to the chain. ``recordedAt`` is always assigned by the server."""
        recorded = format_timestamp(now or datetime.now(UTC))
        occurred = format_timestamp(event.occurredAt) if event.occurredAt else recorded
        # Normalize the payload exactly as it will be re-read from storage, so the hash
        # computed here always equals the hash recomputed during verification.
        payload = json.loads(canonical_json(event.payload))

        def build_record(head: ChainHead | None) -> dict[str, Any]:
            record: dict[str, Any] = {
                "hashVersion": HASH_VERSION,
                "sequence": 1 if head is None else head.sequence + 1,
                "eventId": str(uuid.uuid4()),
                "eventType": event.eventType,
                "actorId": event.actorId,
                "resourceType": event.resourceType,
                "resourceId": event.resourceId,
                "payload": payload,
                "occurredAt": occurred,
                "recordedAt": recorded,
                "prevHash": GENESIS_HASH if head is None else head.hash,
            }
            record["hash"] = compute_hash(record, self._hmac_key)
            return record

        return self._repo.append(build_record)

    # ------------------------------------------------------------------- query
    def query_events(
        self,
        *,
        actor_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        event_type: str | None = None,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        cursor: str | None = None,
    ) -> EventPage:
        """Filter by any combination of fields. ``time_from`` inclusive, ``time_to`` exclusive."""
        if not 1 <= limit <= MAX_PAGE_SIZE:
            raise InvalidQueryError(f"limit must be between 1 and {MAX_PAGE_SIZE}")
        for name, value in (("from", time_from), ("to", time_to)):
            if value is not None and value.tzinfo is None:
                raise InvalidQueryError(f"'{name}' must include a timezone offset")

        rows = self._repo.query(
            actor_id=actor_id,
            resource_type=resource_type,
            resource_id=resource_id,
            event_type=event_type,
            time_from=time_from,
            time_to=time_to,
            after_sequence=_parse_cursor(cursor),
            limit=limit + 1,  # fetch one extra row to know whether another page exists
        )
        has_more = len(rows) > limit
        items = rows[:limit]
        return EventPage(
            items=[AuditEventOut(**r) for r in items],
            nextCursor=str(items[-1]["sequence"]) if has_more else None,
        )


def _parse_cursor(cursor: str | None) -> int:
    """A cursor is the last ``sequence`` the client has seen."""
    if cursor is None:
        return 0
    try:
        value = int(cursor)
    except ValueError:
        raise InvalidQueryError("invalid cursor") from None
    if value < 0:
        raise InvalidQueryError("invalid cursor")
    return value
