from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditlog.config.settings import Settings
from auditlog.main import create_app
from auditlog.repositories.database import Database
from auditlog.repositories.event_repository import EventRepository
from auditlog.schemas.events import AuditEventIn
from auditlog.services.event_service import EventService
from auditlog.services.retention_service import RetentionService

MakeEvent = Callable[..., dict[str, Any]]
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}  # matches the `client` fixture's settings


def _archive(client: TestClient, days: int | None = 0) -> Any:
    body = {} if days is None else {"retentionDays": days}
    return client.post("/audit/retention/archive", json=body, headers=ADMIN_HEADERS)


@pytest.fixture
def five_events(client: TestClient, make_event: MakeEvent) -> TestClient:
    for i in range(1, 6):
        client.post("/audit/events", json=make_event(resourceId=f"acct-{i}", payload={"n": i}))
    return client


def test_archive_moves_old_records_and_verify_has_no_false_positive(
    five_events: TestClient,
) -> None:
    result = _archive(five_events, 0).json()
    assert result["archivedCount"] == 5
    assert result["archivedThroughSequence"] == 5
    assert result["checkpointEventSequence"] == 6

    verify = five_events.get("/audit/verify").json()
    assert verify["intact"] is True  # the key requirement: no false break
    assert verify["scope"] == "live"
    assert verify["archivedThroughSequence"] == 5
    assert verify["recordsChecked"] == 1  # only the RETENTION_ARCHIVED event is still live


def test_full_verification_covers_the_archive_too(five_events: TestClient) -> None:
    _archive(five_events, 0)
    full = five_events.get("/audit/verify", params={"includeArchived": "true"}).json()
    assert full["intact"] is True
    assert full["scope"] == "full"
    assert full["recordsChecked"] == 6


def test_chain_keeps_growing_after_archival(five_events: TestClient, make_event: MakeEvent) -> None:
    _archive(five_events, 0)
    new = five_events.post("/audit/events", json=make_event()).json()
    assert new["sequence"] == 7
    assert five_events.get("/audit/verify").json()["intact"] is True
    assert five_events.get("/audit/verify", params={"includeArchived": "true"}).json()["intact"]


def test_archived_records_are_hidden_from_queries_unless_requested(five_events: TestClient) -> None:
    _archive(five_events, 0)
    live = five_events.get("/audit/events", params={"eventType": "USER_LOGIN"}).json()["items"]
    assert live == []
    everything = five_events.get(
        "/audit/events", params={"eventType": "USER_LOGIN", "includeArchived": "true"}
    ).json()["items"]
    assert [i["sequence"] for i in everything] == [1, 2, 3, 4, 5]


def test_only_records_older_than_the_window_are_archived(five_events: TestClient) -> None:
    result = _archive(five_events, 30).json()  # everything is brand new
    assert result["archivedCount"] == 0
    assert result["archivedThroughSequence"] is None
    assert five_events.get("/audit/verify").json()["scope"] == "live"


def test_archive_is_repeatable(five_events: TestClient, make_event: MakeEvent) -> None:
    _archive(five_events, 0)
    five_events.post("/audit/events", json=make_event())
    second = _archive(five_events, 0).json()
    assert second["archivedCount"] == 2  # the first archive event + the new record
    assert five_events.get("/audit/verify").json()["intact"] is True
    assert five_events.get("/audit/verify", params={"includeArchived": "true"}).json()["intact"]


def test_default_window_comes_from_settings(db_path: str, make_event: MakeEvent) -> None:
    c = TestClient(create_app(Settings(db_path=db_path, admin_token="t", retention_days=0)))
    c.post("/audit/events", json=make_event())
    r = c.post("/audit/retention/archive", headers={"X-Admin-Token": "t"})
    assert r.status_code == 200
    assert r.json()["archivedCount"] == 1


def test_no_window_configured_is_rejected(five_events: TestClient) -> None:
    assert _archive(five_events, None).status_code == 422


def test_retention_requires_admin_token(five_events: TestClient) -> None:
    r = five_events.post("/audit/retention/archive", json={"retentionDays": 0})
    assert r.status_code == 401


def test_service_archives_only_records_older_than_the_window(db_path: str) -> None:
    """Time-travel with the service: write old records, then run retention 'now'."""
    repo = EventRepository(Database(db_path))
    events = EventService(repo)
    now = datetime.now(UTC)

    def event(n: int) -> AuditEventIn:
        return AuditEventIn(
            eventType="E", actorId="a", resourceType="R", resourceId="r", payload={"n": n}
        )

    for n, age_days in enumerate((100, 90, 20, 1), start=1):
        events.write_event(event(n), now=now - timedelta(days=age_days))

    result = RetentionService(repo).archive(retention_days=30, now=now)
    assert result.archivedCount == 2  # the 100 and 90 day old records
    assert result.archivedThroughSequence == 2
    live = [r["sequence"] for r in repo.iter_all()]
    assert live == [3, 4, 5]  # 5 = RETENTION_ARCHIVED event
