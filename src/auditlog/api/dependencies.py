"""FastAPI dependencies: hand services (built once at startup) to the route handlers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated

from fastapi import Header, HTTPException, Request

from auditlog.core.auth import find_auditor, token_matches
from auditlog.services.event_service import EventService
from auditlog.services.export_service import ExportService
from auditlog.services.redaction_service import RedactionService
from auditlog.services.report_service import ReportService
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


def get_report_service(request: Request) -> ReportService:
    service: ReportService = request.app.state.report_service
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
    if not token_matches(expected, x_admin_token):
        raise HTTPException(401, "missing or invalid X-Admin-Token")


def require_writer(
    request: Request,
    x_writer_token: Annotated[str | None, Header()] = None,
) -> None:
    """Guard for ``POST /audit/events``: only the systems that report events may write.

    Fails closed: with no ``AUDIT_WRITER_TOKEN`` configured, writing is refused.
    """
    expected: str | None = request.app.state.settings.writer_token
    if not expected:
        raise HTTPException(403, "writing is disabled: set AUDIT_WRITER_TOKEN")
    if not token_matches(expected, x_writer_token):
        raise HTTPException(401, "missing or invalid X-Writer-Token")


def require_auditor(
    request: Request,
    x_auditor_token: Annotated[str | None, Header()] = None,
) -> str:
    """Guard for reading audit data (query, export, reports). Returns the auditor's name.

    Fails closed: with no ``AUDIT_AUDITOR_TOKENS`` configured, reading is refused.
    """
    tokens: Mapping[str, str] = request.app.state.settings.auditor_tokens
    if not tokens:
        raise HTTPException(403, "reading is disabled: set AUDIT_AUDITOR_TOKENS")
    name = find_auditor(tokens, x_auditor_token)
    if name is None:
        raise HTTPException(401, "missing or invalid X-Auditor-Token")
    return name
