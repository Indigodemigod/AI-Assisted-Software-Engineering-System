"""HTTP endpoint for the retention policy (privileged)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from auditlog.api.dependencies import get_retention_service, require_admin
from auditlog.errors import InvalidRequestError
from auditlog.schemas.retention import RetentionRequest, RetentionResult
from auditlog.services.retention_service import RetentionService

router = APIRouter(
    prefix="/audit/retention", tags=["retention"], dependencies=[Depends(require_admin)]
)


@router.post("/archive", response_model=RetentionResult)
def archive_old_records(
    service: Annotated[RetentionService, Depends(get_retention_service)],
    body: RetentionRequest | None = None,
) -> RetentionResult:
    """Move records older than the retention window to the archive. Verification stays valid."""
    try:
        return service.archive(body.retentionDays if body else None)
    except InvalidRequestError as exc:
        raise HTTPException(422, str(exc)) from None
