"""HTTP endpoint for chain verification."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from auditlog.api.dependencies import get_verification_service
from auditlog.schemas.verification import VerifyResult
from auditlog.services.verification_service import VerificationService

router = APIRouter(prefix="/audit", tags=["verification"])


@router.get("/verify", response_model=VerifyResult)
def verify_chain(
    service: Annotated[VerificationService, Depends(get_verification_service)],
) -> VerifyResult:
    """Walk the entire chain and report whether it is intact."""
    return service.verify_chain()
