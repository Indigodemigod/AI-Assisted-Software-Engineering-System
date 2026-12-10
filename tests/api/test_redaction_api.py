from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditlog.config.settings import Settings
from auditlog.main import create_app

MakeEvent = Callable[..., dict[str, Any]]
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}  # matches the `client` fixture's settings


def _redact(client: TestClient, sequence: int, fields: list[str], **kw: Any) -> Any:
    body = {"sequence": sequence, "fields": fields, "reason": "GDPR request", "actorId": "dpo-1"}
    body.update(kw)
    return client.post("/audit/redactions", json=body, headers=ADMIN_HEADERS)


@pytest.fixture
def with_pii(client: TestClient, make_event: MakeEvent) -> TestClient:
    client.post("/audit/events", json=make_event(payload={"account": "9876543210", "note": "hi"}))
    client.post("/audit/events", json=make_event())
    return client


def test_chain_stays_valid_after_redaction(with_pii: TestClient) -> None:
    before = with_pii.get("/audit/events").json()["items"][0]
    assert _redact(with_pii, 1, ["account"]).status_code == 200

    after = with_pii.get("/audit/events").json()["items"][0]
    assert after["payload"] == {"note": "hi"}  # value gone
    assert after["redactedFields"] == ["account"]
    assert after["hash"] == before["hash"]  # the record hash did not change
    assert after["payloadCommitments"] == before["payloadCommitments"]

    result = with_pii.get("/audit/verify").json()
    assert result["intact"] is True
    assert result["redactedFieldCount"] == 1


def test_redaction_is_recorded_in_the_chain(with_pii: TestClient) -> None:
    result = _redact(with_pii, 1, ["account"], reason="erasure ticket 77").json()
    assert result["auditEventSequence"] == 3
    event = with_pii.get("/audit/events", params={"eventType": "FIELD_REDACTED"}).json()["items"][0]
    assert event["actorId"] == "dpo-1"
    assert event["resourceId"] == "1"
    assert event["payload"]["fields"] == ["account"]
    assert event["payload"]["reason"] == "erasure ticket 77"
    assert "9876543210" not in str(event)  # the erased value is never copied into the event


def test_redacted_value_is_gone_from_every_api_response(with_pii: TestClient) -> None:
    _redact(with_pii, 1, ["account"])
    for path in ("/audit/events", "/audit/export?resourceId=acct-1"):
        assert "9876543210" not in with_pii.get(path).text


def test_salts_are_never_exposed_by_the_query_api(with_pii: TestClient) -> None:
    assert "payloadSalts" not in with_pii.get("/audit/events").json()["items"][0]


def test_cannot_redact_the_same_field_twice(with_pii: TestClient) -> None:
    assert _redact(with_pii, 1, ["account"]).status_code == 200
    assert _redact(with_pii, 1, ["account"]).status_code == 422


@pytest.mark.parametrize(
    ("kwargs", "status"),
    [
        ({"sequence": 99, "fields": ["account"]}, 404),
        ({"sequence": 1, "fields": ["nope"]}, 422),
        ({"sequence": 1, "fields": []}, 422),
        ({"sequence": 0, "fields": ["account"]}, 422),
    ],
)
def test_invalid_redactions(with_pii: TestClient, kwargs: dict[str, Any], status: int) -> None:
    assert _redact(with_pii, **kwargs).status_code == status


def test_service_generated_events_cannot_be_redacted(with_pii: TestClient) -> None:
    _redact(with_pii, 1, ["account"])
    assert _redact(with_pii, 3, ["reason"]).status_code == 422


def test_clients_cannot_forge_reserved_event_types(
    client: TestClient, make_event: MakeEvent
) -> None:
    for reserved in ("FIELD_REDACTED", "RETENTION_ARCHIVED"):
        r = client.post("/audit/events", json=make_event(eventType=reserved))
        assert r.status_code == 422


def test_redaction_requires_the_admin_token(with_pii: TestClient) -> None:
    body = {"sequence": 1, "fields": ["account"], "reason": "r", "actorId": "x"}
    assert with_pii.post("/audit/redactions", json=body).status_code == 401
    bad = {"X-Admin-Token": "wrong"}
    assert with_pii.post("/audit/redactions", json=body, headers=bad).status_code == 401


def test_redaction_is_refused_when_no_admin_token_is_configured(
    db_path: str, make_event: MakeEvent
) -> None:
    open_client = TestClient(create_app(Settings(db_path=db_path)))  # no admin token configured
    open_client.post("/audit/events", json=make_event())
    body = {"sequence": 1, "fields": ["ip"], "reason": "r", "actorId": "x"}
    r = open_client.post("/audit/redactions", json=body, headers=ADMIN_HEADERS)
    assert r.status_code == 403  # fails closed


def test_redacting_several_fields_at_once(client: TestClient, make_event: MakeEvent) -> None:
    client.post("/audit/events", json=make_event(payload={"a": 1, "b": 2, "c": 3}))
    assert _redact(client, 1, ["a", "c", "a"]).json()["redactedFields"] == ["a", "c"]
    item = client.get("/audit/events").json()["items"][0]
    assert item["payload"] == {"b": 2}
    assert client.get("/audit/verify").json()["intact"] is True
