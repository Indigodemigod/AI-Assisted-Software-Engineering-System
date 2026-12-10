"""HTTP endpoints for writing and querying events.

Handlers are thin: parse the request, call the service, translate errors. Only POST (append) and
GET (read) exist for events - deliberately no update or delete.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from auditlog.api.dependencies import get_event_service, require_auditor, require_writer
from auditlog.errors import InvalidQueryError, InvalidRequestError
from auditlog.schemas.events import AuditEventIn, AuditEventOut, EventPage
from auditlog.services.event_service import MAX_PAGE_SIZE, EventService

router = APIRouter(prefix="/audit", tags=["events"])

EventServiceDep = Annotated[EventService, Depends(get_event_service)]


@router.post(
    "/events",
    response_model=AuditEventOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_writer)],
)
def write_event(event: AuditEventIn, service: EventServiceDep) -> dict[str, Any]:
    """Append an event (writer token). ``recordedAt`` is always assigned by the server."""
    try:
        return service.write_event(event)
    except InvalidRequestError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/events", response_model=EventPage, dependencies=[Depends(require_auditor)])
def query_events(
    service: EventServiceDep,
    actorId: str | None = None,  # noqa: N803
    resourceType: str | None = None,  # noqa: N803
    resourceId: str | None = None,  # noqa: N803
    eventType: str | None = None,  # noqa: N803
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 50,
    cursor: str | None = None,
    includeArchived: bool = False,  # noqa: N803
) -> EventPage:
    """Query events (auditor token). ``from`` is inclusive, ``to`` exclusive.

    Archived records are excluded unless ``includeArchived=true``.
    """
    try:
        return service.query_events(
            actor_id=actorId,
            resource_type=resourceType,
            resource_id=resourceId,
            event_type=eventType,
            time_from=from_,
            time_to=to,
            limit=limit,
            cursor=cursor,
            include_archived=includeArchived,
        )
    except InvalidQueryError as exc:
        raise HTTPException(422, str(exc)) from None
