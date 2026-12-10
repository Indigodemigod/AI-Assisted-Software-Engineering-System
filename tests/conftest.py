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
ADMIN_HEADERS = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture
def db_path(tmp_path: Path) -> str:
    return str(tmp_path / "audit.db")


@pytest.fixture
def client(db_path: str) -> TestClient:
    return TestClient(create_app(Settings(db_path=db_path, admin_token=ADMIN_TOKEN)))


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
