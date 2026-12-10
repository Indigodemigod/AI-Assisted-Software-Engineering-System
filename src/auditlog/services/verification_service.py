"""Business logic for chain verification."""

from __future__ import annotations

from auditlog.core.verification import ChainAnchor, verify_records
from auditlog.repositories.event_repository import EventRepository
from auditlog.schemas.verification import VerifyResult


class VerificationService:
    def __init__(self, repository: EventRepository, hmac_key: bytes | None = None) -> None:
        self._repo = repository
        self._hmac_key = hmac_key

    def verify_chain(self, include_archived: bool = False) -> VerifyResult:
        """Verify the chain.

        Default (``live``): start at the latest archive checkpoint, so archived records are not
        reported as missing. ``include_archived=True`` (``full``): re-verify everything from the
        genesis record, including the archive.
        """
        if include_archived:
            return verify_records(
                self._repo.iter_all(include_archived=True), self._hmac_key, scope="full"
            )
        checkpoint = self._repo.latest_checkpoint()
        anchor = (
            None
            if checkpoint is None
            else ChainAnchor(checkpoint["through_sequence"], checkpoint["through_hash"])
        )
        return verify_records(self._repo.iter_all(), self._hmac_key, anchor=anchor, scope="live")
