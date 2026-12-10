"""HTTP endpoint for the regulator's account-access report."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from auditlog.api.dependencies import get_report_service, require_auditor
from auditlog.errors import InvalidQueryError
from auditlog.schemas.reports import AccountAccessReport
from auditlog.services.report_service import ReportService

router = APIRouter(prefix="/audit/reports", tags=["reports"])


@router.get("/account-access", response_model=AccountAccessReport)
def account_access_report(
    service: Annotated[ReportService, Depends(get_report_service)],
    auditor: Annotated[str, Depends(require_auditor)],
    accountId: Annotated[str, Query(min_length=1, max_length=200)],  # noqa: N803
    from_: Annotated[datetime | None, Query(alias="from")] = None,
    to: datetime | None = None,
) -> AccountAccessReport:
    """Who accessed one client account, how often, how and why - with an integrity proof.

    Requires an auditor token. ``from`` is inclusive, ``to`` exclusive (both need a timezone).
    """
    try:
        return service.account_access_report(
            account_id=accountId, requested_by=auditor, time_from=from_, time_to=to
        )
    except InvalidQueryError as exc:
        raise HTTPException(422, str(exc)) from None
