"""Retention: archive old records without producing a false tamper alarm.

Records recorded before ``now - retention_days`` are moved to the archive table (a prefix of the
chain). A checkpoint stores the last archived sequence and hash, and a ``RETENTION_ARCHIVED``
event with the same data is appended to the chain itself. Verification starts at the checkpoint
and insists the chain contains the matching event, so the checkpoint cannot be forged to hide
deleted records.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from auditlog.core.hashing import format_timestamp
from auditlog.core.records import RETENTION_ARCHIVED, build_record
from auditlog.errors import InvalidRequestError
from auditlog.repositories.event_repository import ArchiveInfo, ChainHead, EventRepository
from auditlog.schemas.retention import RetentionResult


class RetentionService:
    def __init__(
        self,
        repository: EventRepository,
        hmac_key: bytes | None = None,
        default_retention_days: int | None = None,
    ) -> None:
        self._repo = repository
        self._hmac_key = hmac_key
        self._default_days = default_retention_days

    def archive(
        self, retention_days: int | None = None, now: datetime | None = None
    ) -> RetentionResult:
        days = retention_days if retention_days is not None else self._default_days
        if days is None:
            raise InvalidRequestError(
                "no retention window: pass retentionDays or set AUDIT_RETENTION_DAYS"
            )
        current = now or datetime.now(UTC)
        cutoff = format_timestamp(current - timedelta(days=days))
        recorded = format_timestamp(current)

        def make_event(head: ChainHead, info: ArchiveInfo) -> dict[str, Any]:
            return build_record(
                head=head,
                event_type=RETENTION_ARCHIVED,
                actor_id="system:retention",
                resource_type="AUDIT_LOG",
                resource_id="chain",
                payload={
                    "archivedThroughSequence": info.through_sequence,
                    "archivedThroughHash": info.through_hash,
                    "recordCount": info.record_count,
                    "cutoff": info.cutoff,
                },
                occurred_at=None,
                recorded_at=recorded,
                hmac_key=self._hmac_key,
            )

        outcome = self._repo.archive_before(cutoff, recorded, make_event)
        if outcome is None:
            return RetentionResult(archivedCount=0, cutoff=cutoff)
        info, event = outcome
        return RetentionResult(
            archivedCount=info.record_count,
            cutoff=cutoff,
            archivedThroughSequence=info.through_sequence,
            archivedThroughHash=info.through_hash,
            checkpointEventSequence=event["sequence"],
        )
