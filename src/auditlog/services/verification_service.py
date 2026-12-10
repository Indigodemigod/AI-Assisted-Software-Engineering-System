"""Business logic for chain verification."""

from __future__ import annotations

from auditlog.core.verification import verify_records
from auditlog.repositories.event_repository import EventRepository
from auditlog.schemas.verification import VerifyResult


class VerificationService:
    def __init__(self, repository: EventRepository, hmac_key: bytes | None = None) -> None:
        self._repo = repository
        self._hmac_key = hmac_key

    def verify_chain(self) -> VerifyResult:
        """Walk the entire chain and report whether it is intact."""
        return verify_records(self._repo.iter_all(), self._hmac_key)
