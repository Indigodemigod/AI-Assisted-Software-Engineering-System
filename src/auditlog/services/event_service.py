"""Business logic for writing and querying audit events."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from auditlog.core.access import ACCOUNT_DATA_ACCESSED, validate_access_event
from auditlog.core.hashing import format_timestamp
from auditlog.core.records import RESERVED_EVENT_TYPES, build_record
from auditlog.errors import InvalidQueryError, InvalidRequestError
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
        if event.eventType in RESERVED_EVENT_TYPES:
            raise InvalidRequestError(
                f"event type '{event.eventType}' is reserved for the service itself"
            )
        if event.eventType == ACCOUNT_DATA_ACCESSED:
            try:
                validate_access_event(event.resourceType, event.payload)
            except ValueError as exc:
                raise InvalidRequestError(str(exc)) from None
        recorded = format_timestamp(now or datetime.now(UTC))
        occurred = format_timestamp(event.occurredAt) if event.occurredAt else None

        def make(head: ChainHead | None) -> dict[str, Any]:
            return build_record(
                head=head,
                event_type=event.eventType,
                actor_id=event.actorId,
                resource_type=event.resourceType,
                resource_id=event.resourceId,
                payload=event.payload,
                occurred_at=occurred,
                recorded_at=recorded,
                hmac_key=self._hmac_key,
            )

        return self._repo.append(make)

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
        include_archived: bool = False,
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
            include_archived=include_archived,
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
