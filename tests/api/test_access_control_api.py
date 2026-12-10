"""Who may call what: writer, auditor and admin roles, and `verify` staying open."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

# These match the values in tests/conftest.py (the `client` fixtures' settings).
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}
WRITER_HEADERS = {"X-Writer-Token": "test-writer-token"}
AUDITOR_HEADERS = {"X-Auditor-Token": "test-auditor-token"}
AUDITOR_NAME = "regulator-1"

MakeEvent = Callable[..., dict[str, Any]]
ClientFactory = Callable[..., TestClient]

# every endpoint a regulator would use to read the log, with the role needed
READ_ENDPOINTS = ["/audit/events", "/audit/export?resourceId=acct-1"]


# ------------------------------------------------------------------ writer role
def test_write_needs_a_writer_token(anon_client: TestClient, make_event: MakeEvent) -> None:
    assert anon_client.post("/audit/events", json=make_event()).status_code == 401


def test_write_with_the_wrong_token_is_refused(
    anon_client: TestClient, make_event: MakeEvent
) -> None:
    r = anon_client.post("/audit/events", json=make_event(), headers={"X-Writer-Token": "nope"})
    assert r.status_code == 401


def test_write_with_a_writer_token_succeeds(anon_client: TestClient, make_event: MakeEvent) -> None:
    r = anon_client.post("/audit/events", json=make_event(), headers=WRITER_HEADERS)
    assert r.status_code == 201


def test_auditor_and_admin_tokens_cannot_write(
    anon_client: TestClient, make_event: MakeEvent
) -> None:
    for headers in (AUDITOR_HEADERS, ADMIN_HEADERS):
        r = anon_client.post("/audit/events", json=make_event(), headers=headers)
        assert r.status_code == 401


def test_write_is_disabled_when_no_writer_token_is_configured(
    db_path: str, make_event: MakeEvent, client_factory: ClientFactory
) -> None:
    c = client_factory(db_path, writer_token=None)
    assert c.post("/audit/events", json=make_event()).status_code == 403  # fails closed


def test_rejected_write_leaves_nothing_in_the_chain(
    anon_client: TestClient, make_event: MakeEvent
) -> None:
    anon_client.post("/audit/events", json=make_event())
    assert anon_client.get("/audit/events", headers=AUDITOR_HEADERS).json()["items"] == []


# ------------------------------------------------------------------ auditor role
@pytest.mark.parametrize("path", READ_ENDPOINTS)
def test_reading_needs_an_auditor_token(anon_client: TestClient, path: str) -> None:
    assert anon_client.get(path).status_code == 401


@pytest.mark.parametrize("path", READ_ENDPOINTS)
def test_reading_with_the_wrong_token_is_refused(anon_client: TestClient, path: str) -> None:
    assert anon_client.get(path, headers={"X-Auditor-Token": "nope"}).status_code == 401


@pytest.mark.parametrize("path", READ_ENDPOINTS)
def test_writer_and_admin_tokens_cannot_read(anon_client: TestClient, path: str) -> None:
    for headers in (WRITER_HEADERS, ADMIN_HEADERS):
        assert anon_client.get(path, headers=headers).status_code == 401


@pytest.mark.parametrize("path", READ_ENDPOINTS)
def test_reading_with_an_auditor_token_succeeds(anon_client: TestClient, path: str) -> None:
    assert anon_client.get(path, headers=AUDITOR_HEADERS).status_code == 200


@pytest.mark.parametrize("path", READ_ENDPOINTS)
def test_reading_is_disabled_when_no_auditor_is_configured(
    db_path: str, client_factory: ClientFactory, path: str
) -> None:
    c = client_factory(db_path, auditor_tokens={})
    assert c.get(path).status_code == 403  # fails closed


def test_each_auditor_has_their_own_token(db_path: str, client_factory: ClientFactory) -> None:
    c = client_factory(db_path, auditor_tokens={"sec": "tok-a", "internal": "tok-b"})
    for token in ("tok-a", "tok-b"):
        assert c.get("/audit/events", headers={"X-Auditor-Token": token}).status_code == 200
    assert c.get("/audit/events", headers={"X-Auditor-Token": "tok-c"}).status_code == 401


def test_auditor_guard_identifies_who_is_calling() -> None:
    from types import SimpleNamespace

    from auditlog.api.dependencies import require_auditor
    from auditlog.config.settings import Settings

    settings = Settings(auditor_tokens={AUDITOR_NAME: "tok-x"})
    request: Any = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=settings)))
    assert require_auditor(request, "tok-x") == AUDITOR_NAME


# ------------------------------------------------------------------ verify stays open
def test_verify_needs_no_token(anon_client: TestClient) -> None:
    r = anon_client.get("/audit/verify")
    assert r.status_code == 200
    assert r.json()["intact"] is True


def test_verify_does_not_expose_event_contents(
    anon_client: TestClient, make_event: MakeEvent
) -> None:
    anon_client.post(
        "/audit/events", json=make_event(payload={"ssn": "123-45-6789"}), headers=WRITER_HEADERS
    )
    body = anon_client.get("/audit/verify").text
    assert "123-45-6789" not in body and "user-1" not in body


# ------------------------------------------------------------------ admin role is unchanged
def test_admin_endpoints_still_need_the_admin_token(
    anon_client: TestClient, make_event: MakeEvent
) -> None:
    anon_client.post("/audit/events", json=make_event(), headers=WRITER_HEADERS)
    body = {"sequence": 1, "fields": ["ip"], "reason": "r", "actorId": "x"}
    for headers in (WRITER_HEADERS, AUDITOR_HEADERS):
        assert anon_client.post("/audit/redactions", json=body, headers=headers).status_code == 401
    assert (
        anon_client.post("/audit/redactions", json=body, headers=ADMIN_HEADERS).status_code == 200
    )
