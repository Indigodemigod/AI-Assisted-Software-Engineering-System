"""Business logic for the account-access compliance report (Scenario C)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from auditlog.core.access import ACCOUNT_DATA_ACCESSED, ACCOUNT_RESOURCE_TYPE
from auditlog.core.access_report import DEFAULT_MAX_LISTED, summarize_accesses
from auditlog.core.hashing import format_timestamp
from auditlog.core.records import REPORT_GENERATED, build_record
from auditlog.errors import InvalidQueryError
from auditlog.repositories.event_repository import ChainHead, EventRepository
from auditlog.schemas.reports import AccountAccessReport
from auditlog.services.verification_service import VerificationService

PAGE_SIZE = 500


class ReportService:
    def __init__(
        self,
        repository: EventRepository,
        verification: VerificationService,
        hmac_key: bytes | None = None,
        max_listed: int = DEFAULT_MAX_LISTED,
    ) -> None:
        self._repo = repository
        self._verification = verification
        self._hmac_key = hmac_key
        self._max_listed = max_listed

    def account_access_report(
        self,
        *,
        account_id: str,
        requested_by: str,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        now: datetime | None = None,
    ) -> AccountAccessReport:
        """Who accessed ``account_id`` in the period, plus proof the answer can be trusted.

        ``time_from`` is inclusive and ``time_to`` exclusive, on ``occurredAt`` - the same
        convention as ``GET /audit/events``. Archived records are included: a regulator's
        question does not stop at the retention window.

        Every run that passes input validation is first recorded in the chain as a
        ``REPORT_GENERATED`` event naming the auditor ("audit the auditors"). It is written
        *before* the report is built, so no report exists without a record of who ran it, and the
        report's own integrity check covers that record.
        """
        for name, value in (("from", time_from), ("to", time_to)):
            if value is not None and value.tzinfo is None:
                raise InvalidQueryError(f"'{name}' must include a timezone offset")
        if time_from is not None and time_to is not None and time_from >= time_to:
            raise InvalidQueryError("'from' must be earlier than 'to'")

        generated_at = format_timestamp(now or datetime.now(UTC))
        period_from = format_timestamp(time_from) if time_from else None
        period_to = format_timestamp(time_to) if time_to else None

        def make_event(head: ChainHead | None) -> dict[str, Any]:
            return build_record(
                head=head,
                event_type=REPORT_GENERATED,
                # "auditor:" keeps auditors apart from employees who may share a name
                actor_id=f"auditor:{requested_by}",
                resource_type=ACCOUNT_RESOURCE_TYPE,
                resource_id=account_id,
                payload={
                    "report": "account-access",
                    "periodFrom": period_from,
                    "periodTo": period_to,
                },
                occurred_at=None,
                recorded_at=generated_at,
                hmac_key=self._hmac_key,
            )

        run_event = self._repo.append(make_event)

        summary = summarize_accesses(
            self._access_records(account_id, time_from, time_to), self._max_listed
        )
        # Full verification (live + archive) because the report reads archived records too.
        integrity = self._verification.verify_chain(include_archived=True)

        return AccountAccessReport(
            accountId=account_id,
            periodFrom=period_from,
            periodTo=period_to,
            generatedAt=generated_at,
            requestedBy=requested_by,
            reportEventSequence=run_event["sequence"],
            integrity=integrity,
            **summary,
        )

    def _access_records(
        self, account_id: str, time_from: datetime | None, time_to: datetime | None
    ) -> Iterator[dict[str, Any]]:
        """Stream every access record for the account, page by page (counts must be complete)."""
        after = 0
        while True:
            rows = self._repo.query(
                event_type=ACCOUNT_DATA_ACCESSED,
                resource_type=ACCOUNT_RESOURCE_TYPE,
                resource_id=account_id,
                time_from=time_from,
                time_to=time_to,
                after_sequence=after,
                limit=PAGE_SIZE,
                include_archived=True,
            )
            yield from rows
            if len(rows) < PAGE_SIZE:
                return
            after = rows[-1]["sequence"]
