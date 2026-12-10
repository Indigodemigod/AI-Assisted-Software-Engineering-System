"""FastAPI dependencies: hand services (built once at startup) to the route handlers."""

from __future__ import annotations

from fastapi import Request

from auditlog.services.event_service import EventService
from auditlog.services.verification_service import VerificationService


def get_event_service(request: Request) -> EventService:
    service: EventService = request.app.state.event_service
    return service


def get_verification_service(request: Request) -> VerificationService:
    service: VerificationService = request.app.state.verification_service
    return service
