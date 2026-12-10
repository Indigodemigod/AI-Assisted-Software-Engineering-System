from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditlog.config.settings import Settings
from auditlog.main import create_app

ADMIN_TOKEN = "test-admin-token"
WRITER_TOKEN = "test-writer-token"
AUDITOR_NAME = "regulator-1"
AUDITOR_TOKEN = "test-auditor-token"
ADMIN_HEADERS = {"X-Admin-Token": ADMIN_TOKEN}
WRITER_HEADERS = {"X-Writer-Token": WRITER_TOKEN}
AUDITOR_HEADERS = {"X-Auditor-Token": AUDITOR_TOKEN}
# What the default test client sends on every request: it may write and read, but must pass the
# admin header explicitly (as before) so privileged calls stay visible in each test.
DEFAULT_HEADERS = {**WRITER_HEADERS, **AUDITOR_HEADERS}


def make_settings(db_path: str, **overrides: Any) -> Settings:
    """Settings with all roles configured; pass e.g. ``admin_token=None`` to switch one off."""
    values: dict[str, Any] = {
        "db_path": db_path,
        "admin_token": ADMIN_TOKEN,
        "writer_token": WRITER_TOKEN,
        "auditor_tokens": {AUDITOR_NAME: AUDITOR_TOKEN},
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture
def db_path(tmp_path: Path) -> str:
    return str(tmp_path / "audit.db")


@pytest.fixture
def client_factory() -> Callable[..., TestClient]:
    """Build a client (with writer + auditor headers) for custom settings."""

    def _make(db_path: str, **overrides: Any) -> TestClient:
        app = create_app(make_settings(db_path, **overrides))
        return TestClient(app, headers=DEFAULT_HEADERS)

    return _make


@pytest.fixture
def client(db_path: str, client_factory: Callable[..., TestClient]) -> TestClient:
    return client_factory(db_path)


@pytest.fixture
def anon_client(db_path: str) -> TestClient:
    """Same configuration as ``client`` (same database) but sends no tokens at all."""
    return TestClient(create_app(make_settings(db_path)))


@pytest.fixture
def make_event() -> Callable[..., dict[str, Any]]:
    def _make(**overrides: Any) -> dict[str, Any]:
        body: dict[str, Any] = {
            "eventType": "USER_LOGIN",
            "actorId": "user-1",
            "resourceType": "ACCOUNT",
            "resourceId": "acct-1",
            "payload": {"ip": "10.0.0.1"},
        }
        body.update(overrides)
        return body

    return _make


@pytest.fixture
def raw_db(db_path: str) -> Callable[[str, tuple[Any, ...]], None]:
    """Execute SQL directly against the data store, simulating an attacker/DBA."""

    def _exec(sql: str, params: tuple[Any, ...] = ()) -> None:
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(sql, params)
            conn.commit()
        finally:
            conn.close()

    return _exec
