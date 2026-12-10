"""FastAPI dependencies: hand services (built once at startup) to the route handlers."""

from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Header, HTTPException, Request

from auditlog.services.event_service import EventService
from auditlog.services.export_service import ExportService
from auditlog.services.redaction_service import RedactionService
from auditlog.services.retention_service import RetentionService
from auditlog.services.verification_service import VerificationService


def get_event_service(request: Request) -> EventService:
    service: EventService = request.app.state.event_service
    return service


def get_verification_service(request: Request) -> VerificationService:
    service: VerificationService = request.app.state.verification_service
    return service


def get_redaction_service(request: Request) -> RedactionService:
    service: RedactionService = request.app.state.redaction_service
    return service


def get_retention_service(request: Request) -> RetentionService:
    service: RetentionService = request.app.state.retention_service
    return service


def get_export_service(request: Request) -> ExportService:
    service: ExportService = request.app.state.export_service
    return service


def require_admin(
    request: Request,
    x_admin_token: Annotated[str | None, Header()] = None,
) -> None:
    """Guard for the privileged endpoints (redaction, retention).

    Fails closed: if ``AUDIT_ADMIN_TOKEN`` is not configured the endpoints are refused, so a
    misconfigured deployment cannot let anonymous callers erase data.
    """
    expected: str | None = request.app.state.settings.admin_token
    if not expected:
        raise HTTPException(403, "privileged endpoints are disabled: set AUDIT_ADMIN_TOKEN")
    if x_admin_token is None or not hmac.compare_digest(
        x_admin_token.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(401, "missing or invalid X-Admin-Token")
