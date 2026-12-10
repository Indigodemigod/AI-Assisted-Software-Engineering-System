from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditlog.core.hashing import GENESIS_HASH

MakeEvent = Callable[..., dict[str, Any]]


def test_write_returns_chain_fields_and_server_timestamp(
    client: TestClient, make_event: MakeEvent
) -> None:
    r = client.post("/audit/events", json=make_event())
    assert r.status_code == 201
    body = r.json()
    assert body["sequence"] == 1
    assert body["prevHash"] == GENESIS_HASH
    assert len(body["hash"]) == 64
    assert body["recordedAt"].endswith("Z")
    assert body["occurredAt"] == body["recordedAt"]  # defaults to server time


def test_records_are_chained(client: TestClient, make_event: MakeEvent) -> None:
    first = client.post("/audit/events", json=make_event()).json()
    second = client.post("/audit/events", json=make_event()).json()
    assert second["sequence"] == 2
    assert second["prevHash"] == first["hash"]


def test_caller_supplied_timestamp_is_normalized_to_utc(
    client: TestClient, make_event: MakeEvent
) -> None:
    r = client.post("/audit/events", json=make_event(occurredAt="2026-01-01T05:30:00+05:30"))
    assert r.status_code == 201
    assert r.json()["occurredAt"] == "2026-01-01T00:00:00.000000Z"


@pytest.mark.parametrize(
    "bad",
    [
        {"eventType": ""},
        {"actorId": None},
        {"payload": "not-an-object"},
        {"occurredAt": "2026-01-01T00:00:00"},  # naive timestamp
        {"occurredAt": "garbage"},
        {"unexpected": 1},  # extra fields forbidden
    ],
)
def test_invalid_input_is_rejected(client: TestClient, make_event: MakeEvent, bad: dict) -> None:
    r = client.post("/audit/events", json=make_event(**bad))
    assert r.status_code == 422


def test_missing_required_field_is_rejected(client: TestClient, make_event: MakeEvent) -> None:
    body = make_event()
    del body["resourceId"]
    assert client.post("/audit/events", json=body).status_code == 422


def test_deeply_nested_payload_is_rejected(client: TestClient, make_event: MakeEvent) -> None:
    payload: dict[str, Any] = {}
    cursor = payload
    for _ in range(15):
        cursor["n"] = {}
        cursor = cursor["n"]
    assert client.post("/audit/events", json=make_event(payload=payload)).status_code == 422


def test_no_update_or_delete_operations_exist(client: TestClient, make_event: MakeEvent) -> None:
    client.post("/audit/events", json=make_event())
    for method in ("put", "patch", "delete"):
        assert getattr(client, method)("/audit/events").status_code == 405
        assert getattr(client, method)("/audit/events/1").status_code == 404
    methods = {
        m
        for route in client.app.routes
        for m in getattr(route, "methods", set())  # type: ignore[attr-defined]
    }
    assert not methods & {"PUT", "PATCH", "DELETE"}


# ---------------------------------------------------------------- query / pagination
@pytest.fixture
def seeded(client: TestClient, make_event: MakeEvent) -> TestClient:
    rows = [
        ("USER_LOGIN", "alice", "ACCOUNT", "a1", "2026-01-01T10:00:00Z"),
        ("RECORD_UPDATED", "alice", "ACCOUNT", "a2", "2026-01-02T10:00:00Z"),
        ("USER_LOGIN", "bob", "ACCOUNT", "a1", "2026-01-03T10:00:00Z"),
        ("PERMISSION_GRANTED", "bob", "USER", "u9", "2026-01-04T10:00:00Z"),
        ("RECORD_UPDATED", "carol", "ACCOUNT", "a1", "2026-01-05T10:00:00Z"),
    ]
    for et, actor, rt, rid, ts in rows:
        r = client.post(
            "/audit/events",
            json=make_event(
                eventType=et, actorId=actor, resourceType=rt, resourceId=rid, occurredAt=ts
            ),
        )
        assert r.status_code == 201
    return client


def _ids(client: TestClient, **params: Any) -> list[int]:
    r = client.get("/audit/events", params=params)
    assert r.status_code == 200
    return [item["sequence"] for item in r.json()["items"]]


def test_query_without_filters_returns_all_in_order(seeded: TestClient) -> None:
    assert _ids(seeded) == [1, 2, 3, 4, 5]


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"actorId": "alice"}, [1, 2]),
        ({"eventType": "USER_LOGIN"}, [1, 3]),
        ({"resourceType": "USER"}, [4]),
        ({"resourceType": "ACCOUNT", "resourceId": "a1"}, [1, 3, 5]),
        ({"actorId": "bob", "eventType": "USER_LOGIN"}, [3]),
        ({"actorId": "alice", "resourceId": "a2", "eventType": "RECORD_UPDATED"}, [2]),
        ({"actorId": "nobody"}, []),
    ],
)
def test_filters_alone_and_combined(
    seeded: TestClient, params: dict[str, str], expected: list[int]
) -> None:
    assert _ids(seeded, **params) == expected


def test_time_range_is_from_inclusive_to_exclusive(seeded: TestClient) -> None:
    assert _ids(seeded, **{"from": "2026-01-02T10:00:00Z", "to": "2026-01-04T10:00:00Z"}) == [2, 3]
    assert _ids(seeded, **{"from": "2026-01-04T10:00:00Z"}) == [4, 5]
    assert _ids(seeded, to="2026-01-02T10:00:00Z") == [1]


def test_time_range_combined_with_other_filters(seeded: TestClient) -> None:
    assert _ids(seeded, actorId="alice", **{"from": "2026-01-02T00:00:00Z"}) == [2]


def test_time_filter_requires_timezone(seeded: TestClient) -> None:
    assert seeded.get("/audit/events", params={"from": "2026-01-01T00:00:00"}).status_code == 422


def test_pagination_has_no_gaps_or_duplicates(seeded: TestClient) -> None:
    seen: list[int] = []
    cursor: str | None = None
    pages = 0
    while True:
        params: dict[str, Any] = {"limit": 2}
        if cursor:
            params["cursor"] = cursor
        body = seeded.get("/audit/events", params=params).json()
        seen.extend(i["sequence"] for i in body["items"])
        pages += 1
        cursor = body["nextCursor"]
        if cursor is None:
            break
    assert seen == [1, 2, 3, 4, 5]
    assert pages == 3


def test_pagination_exact_multiple_has_no_trailing_empty_cursor(seeded: TestClient) -> None:
    body = seeded.get("/audit/events", params={"limit": 5}).json()
    assert len(body["items"]) == 5
    assert body["nextCursor"] is None


def test_pagination_applies_to_filtered_results(seeded: TestClient) -> None:
    first = seeded.get("/audit/events", params={"resourceId": "a1", "limit": 2}).json()
    assert [i["sequence"] for i in first["items"]] == [1, 3]
    second = seeded.get(
        "/audit/events", params={"resourceId": "a1", "limit": 2, "cursor": first["nextCursor"]}
    ).json()
    assert [i["sequence"] for i in second["items"]] == [5]
    assert second["nextCursor"] is None


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 201}, {"cursor": "abc"}, {"cursor": "-1"}]
)
def test_invalid_pagination_parameters(seeded: TestClient, params: dict[str, Any]) -> None:
    assert seeded.get("/audit/events", params=params).status_code == 422
