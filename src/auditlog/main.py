"""Application factory: wires config -> database -> repository -> services -> routers."""

from __future__ import annotations

from fastapi import FastAPI

from auditlog.api import events, export, redactions, reports, retention, verify
from auditlog.config.settings import Settings
from auditlog.repositories.database import Database
from auditlog.repositories.event_repository import EventRepository
from auditlog.services.event_service import EventService
from auditlog.services.export_service import ExportService
from auditlog.services.redaction_service import RedactionService
from auditlog.services.report_service import ReportService
from auditlog.services.retention_service import RetentionService
from auditlog.services.verification_service import VerificationService


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Pass ``Settings`` explicitly in tests; defaults come from the environment."""
    settings = settings or Settings.from_env()
    repository = EventRepository(Database(settings.db_path))
    key = settings.hmac_key

    app = FastAPI(title="Audit Log Service", version="0.2.0")
    app.state.settings = settings
    app.state.event_service = EventService(repository, key)
    app.state.verification_service = VerificationService(repository, key)
    app.state.report_service = ReportService(repository, app.state.verification_service, key)
    app.state.redaction_service = RedactionService(repository, key)
    app.state.retention_service = RetentionService(repository, key, settings.retention_days)
    app.state.export_service = ExportService(repository, hmac_protected=key is not None)
    for module in (events, verify, redactions, retention, export, reports):
        app.include_router(module.router)
    return app


def app_factory() -> FastAPI:
    """Entry point for ``uvicorn auditlog.main:app_factory --factory``."""
    return create_app()
