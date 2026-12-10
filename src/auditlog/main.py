"""Application factory: wires config -> database -> repository -> services -> routers."""

from __future__ import annotations

from fastapi import FastAPI

from auditlog.api import events, verify
from auditlog.config.settings import Settings
from auditlog.repositories.database import Database
from auditlog.repositories.event_repository import EventRepository
from auditlog.services.event_service import EventService
from auditlog.services.verification_service import VerificationService


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Pass ``Settings`` explicitly in tests; defaults come from the environment."""
    settings = settings or Settings.from_env()
    repository = EventRepository(Database(settings.db_path))

    app = FastAPI(title="Audit Log Service", version="0.1.0")
    app.state.event_service = EventService(repository, settings.hmac_key)
    app.state.verification_service = VerificationService(repository, settings.hmac_key)
    app.include_router(events.router)
    app.include_router(verify.router)
    return app


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn auditlog.main:app_factory --factory``."""
    return create_app()
