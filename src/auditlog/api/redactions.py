"""HTTP endpoint for redaction (privileged)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from auditlog.api.dependencies import get_redaction_service, require_admin
from auditlog.errors import InvalidRequestError, NotFoundError
from auditlog.schemas.redaction import RedactionRequest, RedactionResult
from auditlog.services.redaction_service import RedactionService

router = APIRouter(prefix="/audit", tags=["redaction"], dependencies=[Depends(require_admin)])


@router.post("/redactions", response_model=RedactionResult)
def redact_fields(
    body: RedactionRequest,
    service: Annotated[RedactionService, Depends(get_redaction_service)],
) -> RedactionResult:
    """Erase the values of the given payload fields. The chain stays valid and the action is
    recorded as a ``FIELD_REDACTED`` event."""
    try:
        return service.redact(body)
    except NotFoundError as exc:
        raise HTTPException(404, str(exc)) from None
    except InvalidRequestError as exc:
        raise HTTPException(422, str(exc)) from None
