"""FastAPI application: write, query and verify endpoints.

Only POST (append) and GET (read) operations exist; there is deliberately no update or delete.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request, status

from auditlog.schemas import AuditEventIn, AuditEventOut, EventPage, VerifyResult
from auditlog.storage import AuditStore
from auditlog.verification import verify_records

DEFAULT_DB_PATH = "auditlog.db"


def create_app(db_path: str | None = None, hmac_key: bytes | None = None) -> FastAPI:
    """Application factory (makes the app trivially testable with a temp database)."""
    if hmac_key is None:
        env_key = os.environ.get("AUDIT_HMAC_KEY")
        hmac_key = env_key.encode("utf-8") if env_key else None
    store = AuditStore(db_path or os.environ.get("AUDIT_DB_PATH", DEFAULT_DB_PATH), hmac_key)

    app = FastAPI(title="Audit Log Service", version="0.1.0")
    app.state.store = store

    def get_store(request: Request) -> AuditStore:
        store_: AuditStore = request.app.state.store
        return store_

    @app.post("/audit/events", response_model=AuditEventOut, status_code=status.HTTP_201_CREATED)
    def write_event(event: AuditEventIn, request: Request) -> dict[str, object]:
        """Append an event. ``recordedAt`` is always assigned by the server."""
        return get_store(request).append(
            event_type=event.eventType,
            actor_id=event.actorId,
            resource_type=event.resourceType,
            resource_id=event.resourceId,
            payload=event.payload,
            occurred_at=event.occurredAt,
        )

    @app.get("/audit/events", response_model=EventPage)
    def query_events(
        request: Request,
        actorId: str | None = None,  # noqa: N803
        resourceType: str | None = None,  # noqa: N803
        resourceId: str | None = None,  # noqa: N803
        eventType: str | None = None,  # noqa: N803
        from_: Annotated[datetime | None, Query(alias="from")] = None,
        to: datetime | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: str | None = None,
    ) -> EventPage:
        """Filter by any combination of fields. ``from`` is inclusive, ``to`` exclusive."""
        for name, value in (("from", from_), ("to", to)):
            if value is not None and value.tzinfo is None:
                raise HTTPException(422, f"'{name}' must include a timezone offset")
        after = 0
        if cursor is not None:
            try:
                after = int(cursor)
                if after < 0:
                    raise ValueError
            except ValueError:
                raise HTTPException(422, "invalid cursor") from None

        rows = get_store(request).query(
            actor_id=actorId,
            resource_type=resourceType,
            resource_id=resourceId,
            event_type=eventType,
            time_from=from_,
            time_to=to,
            after_sequence=after,
            limit=limit + 1,  # fetch one extra row to know whether another page exists
        )
        has_more = len(rows) > limit
        items = rows[:limit]
        next_cursor = str(items[-1]["sequence"]) if has_more else None
        return EventPage(
            items=[AuditEventOut(**r) for r in items],
            nextCursor=next_cursor,
        )

    @app.get("/audit/verify", response_model=VerifyResult)
    def verify_chain(request: Request) -> VerifyResult:
        """Walk the entire chain and report whether it is intact."""
        s = get_store(request)
        return verify_records(s.iter_all(), s.hmac_key)

    return app


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn auditlog.main:app_factory --factory``."""
    return create_app()
