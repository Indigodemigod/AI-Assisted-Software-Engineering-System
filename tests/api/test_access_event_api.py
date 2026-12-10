from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

MakeEvent = Callable[..., dict[str, Any]]


def _access(make_event: MakeEvent, **payload: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"accessType": "VIEW"}
    body.update(payload)
    return make_event(
        eventType="ACCOUNT_DATA_ACCESSED",
        actorId="employee-77",
        resourceType="ACCOUNT",
        resourceId="acct-1001",
        payload=body,
    )


def test_valid_access_event_is_stored_in_the_chain(
    client: TestClient, make_event: MakeEvent
) -> None:
    r = client.post(
        "/audit/events",
        json=_access(make_event, fields=["balance"], purpose="customer call", channel="portal"),
    )
    assert r.status_code == 201
    body = r.json()
    assert body["eventType"] == "ACCOUNT_DATA_ACCESSED"
    assert body["payload"]["accessType"] == "VIEW"
    assert client.get("/audit/verify").json()["intact"] is True


def test_access_event_without_purpose_is_accepted(
    client: TestClient, make_event: MakeEvent
) -> None:
    # Purpose is optional by design; the report (later step) flags the missing ones.
    assert client.post("/audit/events", json=_access(make_event)).status_code == 201


def test_missing_access_type_returns_422(client: TestClient, make_event: MakeEvent) -> None:
    body = _access(make_event)
    body["payload"] = {"purpose": "x"}
    r = client.post("/audit/events", json=body)
    assert r.status_code == 422
    assert "accessType" in r.json()["detail"]


def test_invalid_access_type_returns_422(client: TestClient, make_event: MakeEvent) -> None:
    r = client.post("/audit/events", json=_access(make_event, accessType="PEEK"))
    assert r.status_code == 422


def test_wrong_resource_type_returns_422(client: TestClient, make_event: MakeEvent) -> None:
    body = _access(make_event)
    body["resourceType"] = "CUSTOMER"
    r = client.post("/audit/events", json=body)
    assert r.status_code == 422
    assert "resourceType" in r.json()["detail"]


def test_client_values_cannot_be_smuggled_in_under_a_new_key(
    client: TestClient, make_event: MakeEvent
) -> None:
    r = client.post("/audit/events", json=_access(make_event, balance=100000))
    assert r.status_code == 422


def test_rejected_access_event_leaves_no_trace_in_the_chain(
    client: TestClient, make_event: MakeEvent
) -> None:
    client.post("/audit/events", json=_access(make_event, accessType="PEEK"))
    assert client.get("/audit/events").json()["items"] == []


def test_other_event_types_are_not_affected(client: TestClient, make_event: MakeEvent) -> None:
    # Same resourceType/payload rules as before for everything that is not an access event.
    r = client.post("/audit/events", json=make_event(payload={"anything": [1, 2]}))
    assert r.status_code == 201
