"""HTTP endpoint for bulk export."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException

from auditlog.api.dependencies import get_export_service, require_auditor
from auditlog.errors import InvalidRequestError
from auditlog.services.export_service import ExportService

router = APIRouter(prefix="/audit", tags=["export"])


@router.get("/export", dependencies=[Depends(require_auditor)])
def export_bundle(
    service: Annotated[ExportService, Depends(get_export_service)],
    actorId: str | None = None,  # noqa: N803
    resourceId: str | None = None,  # noqa: N803
    includeLinks: bool = True,  # noqa: N803
) -> dict[str, Any]:
    """Export all records (live and archived) for an actor and/or resource as a verifiable bundle.

    Requires an auditor token: a bundle contains every unredacted value.

    Verify offline with ``python scripts/verify_bundle.py bundle.json``.
    """
    try:
        return service.export(actor_id=actorId, resource_id=resourceId, include_links=includeLinks)
    except InvalidRequestError as exc:
        raise HTTPException(422, str(exc)) from None
