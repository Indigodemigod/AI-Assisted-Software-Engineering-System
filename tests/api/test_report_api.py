"""The regulator's report: GET /audit/reports/account-access."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

# These match the values in tests/conftest.py (the `client` fixtures' settings).
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}
WRITER_HEADERS = {"X-Writer-Token": "test-writer-token"}
AUDITOR_HEADERS = {"X-Auditor-Token": "test-auditor-token"}

MakeEvent = Callable[..., dict[str, Any]]
REPORT = "/audit/reports/account-access"


def _access(
    client: TestClient,
    make_event: MakeEvent,
    actor: str,
    account: str,
    at: str,
    access_type: str = "VIEW",
    **payload: Any,
) -> None:
    body = make_event(
        eventType="ACCOUNT_DATA_ACCESSED",
        actorId=actor,
        resourceType="ACCOUNT",
        resourceId=account,
        occurredAt=at,
        payload={"accessType": access_type, **payload},
    )
    assert client.post("/audit/events", json=body).status_code == 201


@pytest.fixture
def populated(client: TestClient, make_event: MakeEvent) -> TestClient:
    """Sequences: 1,2,3,6 are accesses to acct-1001; 4 is another account; 5 is not an access."""
    _access(client, make_event, "alice", "acct-1001", "2026-01-10T10:00:00Z", purpose="call")
    _access(client, make_event, "alice", "acct-1001", "2026-01-12T10:00:00Z", "EXPORT",
            fields=["balance"])  # fmt: skip
    _access(client, make_event, "bob", "acct-1001", "2026-01-15T10:00:00Z", purpose="fraud review")
    _access(client, make_event, "bob", "acct-2002", "2026-01-15T11:00:00Z", purpose="call")
    client.post(  # a write to the same account is NOT an access event
        "/audit/events",
        json=make_event(resourceId="acct-1001", occurredAt="2026-01-16T10:00:00Z"),
    )
    _access(client, make_event, "alice", "acct-1001", "2026-02-01T10:00:00Z", "SEARCH")
    return client


def _report(client: TestClient, **params: str) -> dict[str, Any]:
    r = client.get(REPORT, params={"accountId": "acct-1001", **params})
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


# ------------------------------------------------------------------ content (C5, C6)
def test_report_counts_only_this_accounts_access_events(populated: TestClient) -> None:
    report = _report(populated)
    assert report["accountId"] == "acct-1001"
    assert report["totalAccesses"] == 4  # not acct-2002, not the RECORD_UPDATED-style write
    assert [a["sequence"] for a in report["accesses"]] == [1, 2, 3, 6]
    assert report["byAccessType"] == {"EXPORT": 1, "SEARCH": 1, "VIEW": 2}


def test_report_breaks_down_by_actor(populated: TestClient) -> None:
    alice, bob = _report(populated)["byActor"]
    assert alice["actorId"] == "alice" and alice["count"] == 3
    assert alice["byType"] == {"VIEW": 1, "EXPORT": 1, "SEARCH": 1}
    assert alice["firstAccessAt"].startswith("2026-01-10")
    assert alice["lastAccessAt"].startswith("2026-02-01")
    assert bob["actorId"] == "bob" and bob["count"] == 1


def test_report_flags_accesses_without_a_purpose(populated: TestClient) -> None:
    report = _report(populated)
    assert report["accessesWithoutPurpose"] == 2
    assert report["withoutPurposeSequences"] == [2, 6]
    purposes = {a["sequence"]: a["purpose"] for a in report["accesses"]}
    assert purposes == {1: "call", 2: None, 3: "fraud review", 6: None}


def test_report_shows_which_fields_were_touched(populated: TestClient) -> None:
    export = next(a for a in _report(populated)["accesses"] if a["accessType"] == "EXPORT")
    assert export["fields"] == ["balance"]


def test_account_with_no_accesses_gives_an_empty_but_valid_report(populated: TestClient) -> None:
    report = _report(populated, accountId="acct-9999")
    assert report["totalAccesses"] == 0
    assert report["byActor"] == [] and report["accesses"] == []
    assert report["integrity"]["intact"] is True


def test_report_on_an_empty_log(client: TestClient) -> None:
    report = _report(client)
    assert report["totalAccesses"] == 0 and report["integrity"]["intact"] is True


# ------------------------------------------------------------------ period
def test_period_start_is_inclusive_and_end_is_exclusive(populated: TestClient) -> None:
    report = _report(populated, **{"from": "2026-01-12T10:00:00Z", "to": "2026-01-15T10:00:00Z"})
    assert [a["sequence"] for a in report["accesses"]] == [2]  # #2 at `from`; #3 at `to` excluded
    assert report["periodFrom"] == "2026-01-12T10:00:00.000000Z"
    assert report["periodTo"] == "2026-01-15T10:00:00.000000Z"


def test_open_ended_periods(populated: TestClient) -> None:
    assert _report(populated, **{"from": "2026-01-15T00:00:00Z"})["totalAccesses"] == 2
    assert _report(populated, to="2026-01-12T00:00:00Z")["totalAccesses"] == 1
    assert _report(populated)["periodFrom"] is None


def test_report_pages_through_many_records(
    populated: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("auditlog.services.report_service.PAGE_SIZE", 2)  # 4 records = 2 pages
    assert _report(populated)["totalAccesses"] == 4
    monkeypatch.setattr("auditlog.services.report_service.PAGE_SIZE", 4)  # exact multiple
    assert _report(populated)["totalAccesses"] == 4


# ------------------------------------------------------------------ who ran it
def test_report_names_the_auditor_who_ran_it(
    db_path: str, make_event: MakeEvent, client_factory: Callable[..., TestClient]
) -> None:
    c = client_factory(db_path, auditor_tokens={"sec": "tok-a", "internal": "tok-b"})
    r = c.get(REPORT, params={"accountId": "a"}, headers={"X-Auditor-Token": "tok-b"})
    assert r.json()["requestedBy"] == "internal"
    assert r.json()["generatedAt"].endswith("Z")


# ------------------------------------------------------------------ integrity proof (C7)
def test_report_carries_a_passing_integrity_proof(populated: TestClient) -> None:
    integrity = _report(populated)["integrity"]
    assert integrity["intact"] is True
    assert integrity["scope"] == "full"
    assert len(integrity["headHash"]) == 64


def test_editing_an_access_record_is_reported(
    populated: TestClient, raw_db: Callable[..., None]
) -> None:
    raw_db("UPDATE audit_events SET actor_id = 'mallory' WHERE sequence = 3")
    integrity = _report(populated)["integrity"]
    assert integrity["intact"] is False
    assert integrity["firstInvalidSequence"] == 3
    assert integrity["violation"] == "HASH_MISMATCH"


def test_deleting_an_access_record_is_not_silently_hidden(
    populated: TestClient, raw_db: Callable[..., None]
) -> None:
    raw_db("DELETE FROM audit_events WHERE sequence = 2")  # someone removes their own export
    report = _report(populated)
    assert 2 not in [a["sequence"] for a in report["accesses"]]  # it really is gone ...
    assert report["integrity"]["intact"] is False  # ... but the report says it cannot be trusted
    assert report["integrity"]["violation"] == "SEQUENCE_GAP"


def test_archived_accesses_are_still_reported_and_proven(populated: TestClient) -> None:
    r = populated.post("/audit/retention/archive", json={"retentionDays": 0}, headers=ADMIN_HEADERS)
    assert r.status_code == 200
    report = _report(populated)
    assert report["totalAccesses"] == 4  # moved to the archive, still answerable
    assert report["integrity"]["intact"] is True


# ------------------------------------------------------------------ access control
def test_report_needs_an_auditor_token(anon_client: TestClient) -> None:
    assert anon_client.get(REPORT, params={"accountId": "a"}).status_code == 401


def test_writer_and_admin_tokens_cannot_run_the_report(anon_client: TestClient) -> None:
    for headers in (WRITER_HEADERS, ADMIN_HEADERS):
        r = anon_client.get(REPORT, params={"accountId": "a"}, headers=headers)
        assert r.status_code == 401


def test_report_is_disabled_when_no_auditor_is_configured(
    db_path: str, client_factory: Callable[..., TestClient]
) -> None:
    c = client_factory(db_path, auditor_tokens={})
    assert c.get(REPORT, params={"accountId": "a"}).status_code == 403


def test_auditor_token_works(anon_client: TestClient) -> None:
    r = anon_client.get(REPORT, params={"accountId": "a"}, headers=AUDITOR_HEADERS)
    assert r.status_code == 200


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize(
    "params",
    [
        {},  # accountId missing
        {"accountId": ""},
        {"accountId": "a", "from": "2026-01-01T00:00:00"},  # no timezone
        {"accountId": "a", "to": "2026-01-01T00:00:00"},
        {"accountId": "a", "from": "2026-02-01T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
        {"accountId": "a", "from": "2026-01-01T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
        {"accountId": "a", "from": "not-a-date"},
    ],
)
def test_bad_input_returns_422(client: TestClient, params: dict[str, str]) -> None:
    assert client.get(REPORT, params=params).status_code == 422


# ------------------------------------------------------------------ audit the auditors (step 5)
def _run_events(client: TestClient, headers: dict[str, str] | None = None) -> list[dict[str, Any]]:
    r = client.get("/audit/events", params={"eventType": "REPORT_GENERATED"}, headers=headers)
    items: list[dict[str, Any]] = r.json()["items"]
    return items


def test_each_report_run_is_recorded_in_the_chain(populated: TestClient) -> None:
    assert _run_events(populated) == []
    report = _report(populated, **{"from": "2026-01-01T00:00:00Z", "to": "2027-01-01T00:00:00Z"})
    (event,) = _run_events(populated)
    assert event["actorId"] == "auditor:regulator-1"
    assert event["resourceType"] == "ACCOUNT" and event["resourceId"] == "acct-1001"
    assert event["payload"] == {
        "report": "account-access",
        "periodFrom": "2026-01-01T00:00:00.000000Z",
        "periodTo": "2027-01-01T00:00:00.000000Z",
    }
    assert event["sequence"] == report["reportEventSequence"]
    assert event["recordedAt"] == report["generatedAt"]


def test_open_ended_period_is_recorded_as_null(populated: TestClient) -> None:
    _report(populated)
    (event,) = _run_events(populated)
    assert event["payload"]["periodFrom"] is None and event["payload"]["periodTo"] is None


def test_every_run_is_recorded_and_names_who_ran_it(
    db_path: str, make_event: MakeEvent, client_factory: Callable[..., TestClient]
) -> None:
    c = client_factory(db_path, auditor_tokens={"sec": "tok-a", "internal": "tok-b"})
    for token in ("tok-a", "tok-b", "tok-a"):
        r = c.get(REPORT, params={"accountId": "a"}, headers={"X-Auditor-Token": token})
        assert r.status_code == 200
    actors = [e["actorId"] for e in _run_events(c, {"X-Auditor-Token": "tok-a"})]
    assert actors == ["auditor:sec", "auditor:internal", "auditor:sec"]


def test_report_runs_are_not_counted_as_account_accesses(populated: TestClient) -> None:
    first = _report(populated)
    second = _report(populated)  # the first run's own event now exists for the same account
    assert first["totalAccesses"] == second["totalAccesses"] == 4
    assert [a["sequence"] for a in second["accesses"]] == [1, 2, 3, 6]


def test_the_reports_integrity_check_covers_its_own_log_entry(populated: TestClient) -> None:
    report = _report(populated)
    # 6 records written by the fixture + the REPORT_GENERATED event of this very run
    assert report["integrity"]["recordsChecked"] == 7
    assert report["reportEventSequence"] == 7
    assert report["integrity"]["intact"] is True


def test_a_report_run_can_be_found_by_the_account_it_was_about(populated: TestClient) -> None:
    _report(populated)
    r = populated.get(
        "/audit/events", params={"resourceId": "acct-1001", "eventType": "REPORT_GENERATED"}
    )
    assert len(r.json()["items"]) == 1


def test_clients_cannot_forge_a_report_run(client: TestClient, make_event: MakeEvent) -> None:
    body = make_event(eventType="REPORT_GENERATED", actorId="auditor:regulator-1")
    r = client.post("/audit/events", json=body)
    assert r.status_code == 422
    assert "reserved" in r.json()["detail"]
    assert _run_events(client) == []


def test_requests_that_fail_leave_no_report_event(
    populated: TestClient, anon_client: TestClient
) -> None:
    anon_client.get(REPORT, params={"accountId": "acct-1001"})  # no token: 401
    populated.get(REPORT, params={"accountId": "acct-1001", "from": "2026-01-01T00:00:00"})  # 422
    populated.get(REPORT)  # 422, no accountId
    assert _run_events(populated) == []


def test_editing_the_record_of_who_ran_a_report_is_detected(
    populated: TestClient, raw_db: Callable[..., None]
) -> None:
    report = _report(populated)
    raw_db(
        "UPDATE audit_events SET actor_id = 'auditor:nobody' WHERE sequence = ?",
        (report["reportEventSequence"],),
    )
    result = populated.get("/audit/verify").json()
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == report["reportEventSequence"]


def test_deleting_the_record_of_a_report_run_is_detected(
    populated: TestClient, raw_db: Callable[..., None]
) -> None:
    first = _report(populated)
    _report(populated)  # a later record, so the deletion leaves a gap
    raw_db("DELETE FROM audit_events WHERE sequence = ?", (first["reportEventSequence"],))
    assert populated.get("/audit/verify").json()["violation"] == "SEQUENCE_GAP"


def test_a_report_run_record_cannot_be_redacted(populated: TestClient) -> None:
    report = _report(populated)
    body = {
        "sequence": report["reportEventSequence"],
        "fields": ["report"],
        "reason": "hide it",
        "actorId": "admin",
    }
    r = populated.post("/audit/redactions", json=body, headers=ADMIN_HEADERS)
    assert r.status_code == 422
    assert "cannot be redacted" in r.json()["detail"]


def test_report_run_survives_archiving_and_stays_verifiable(populated: TestClient) -> None:
    _report(populated)
    populated.post("/audit/retention/archive", json={"retentionDays": 0}, headers=ADMIN_HEADERS)
    assert populated.get("/audit/verify", params={"includeArchived": "true"}).json()["intact"]
    assert len(_run_events(populated)) == 0  # moved to the archive, out of the live table
    archived = populated.get(
        "/audit/events", params={"eventType": "REPORT_GENERATED", "includeArchived": "true"}
    )
    assert len(archived.json()["items"]) == 1
