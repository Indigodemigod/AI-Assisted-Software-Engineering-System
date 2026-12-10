"""Tamper-detection tests: every test mutates the data store directly, bypassing the API."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient

from auditlog.config.settings import Settings
from auditlog.core.hashing import compute_hash
from auditlog.main import create_app
from auditlog.repositories.database import Database
from auditlog.repositories.event_repository import EventRepository, row_to_record
from auditlog.schemas.events import AuditEventIn
from auditlog.services.event_service import EventService

MakeEvent = Callable[..., dict[str, Any]]
RawDb = Callable[[str, tuple[Any, ...]], None]


@pytest.fixture
def populated(client: TestClient, make_event: MakeEvent) -> TestClient:
    for i in range(1, 6):
        client.post("/audit/events", json=make_event(resourceId=f"acct-{i}", payload={"n": i}))
    return client


def _verify(client: TestClient) -> dict[str, Any]:
    r = client.get("/audit/verify")
    assert r.status_code == 200
    return r.json()


def test_empty_chain_is_intact(client: TestClient) -> None:
    result = _verify(client)
    assert result["intact"] is True
    assert result["recordsChecked"] == 0
    assert result["headHash"] is None


def test_untouched_chain_is_intact(populated: TestClient) -> None:
    result = _verify(populated)
    assert result["intact"] is True
    assert result["recordsChecked"] == 5
    assert result["violation"] is None
    head = populated.get("/audit/events", params={"limit": 200}).json()["items"][-1]["hash"]
    assert result["headHash"] == head


def test_modified_payload_is_detected_at_that_record(populated: TestClient, raw_db: RawDb) -> None:
    raw_db("UPDATE audit_events SET payload = ? WHERE sequence = 3", (json.dumps({"n": 999}),))
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 3
    assert result["violation"] == "HASH_MISMATCH"
    assert result["recordsChecked"] == 2


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("actor_id", "mallory"),
        ("event_type", "SOMETHING_ELSE"),
        ("resource_type", "OTHER"),
        ("resource_id", "other"),
        ("occurred_at", "2020-01-01T00:00:00.000000Z"),
        ("recorded_at", "2020-01-01T00:00:00.000000Z"),
        ("event_id", "forged-id"),
        ("prev_hash", "f" * 64),
    ],
)
def test_modifying_any_hashed_column_is_detected(
    populated: TestClient, raw_db: RawDb, column: str, value: str
) -> None:
    raw_db(f"UPDATE audit_events SET {column} = ? WHERE sequence = 2", (value,))  # noqa: S608
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 2
    assert result["violation"] == "HASH_MISMATCH"


def test_edit_plus_recomputed_hash_is_caught_at_next_record(
    populated: TestClient, db_path: str
) -> None:
    """Attacker edits record 3 AND recomputes its own hash: record 4's link exposes it."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("UPDATE audit_events SET actor_id = 'mallory' WHERE sequence = 3")
    row = conn.execute("SELECT * FROM audit_events WHERE sequence = 3").fetchone()
    new_hash = compute_hash(row_to_record(row))
    conn.execute("UPDATE audit_events SET hash = ? WHERE sequence = 3", (new_hash,))
    conn.commit()
    conn.close()

    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 4
    assert result["violation"] == "PREV_HASH_MISMATCH"


def test_deleted_middle_record_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    raw_db("DELETE FROM audit_events WHERE sequence = 3", ())
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 4
    assert result["violation"] == "SEQUENCE_GAP"


def test_deleted_first_record_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    raw_db("DELETE FROM audit_events WHERE sequence = 1", ())
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 2
    assert result["violation"] == "SEQUENCE_GAP"


def test_renumbered_record_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    raw_db("UPDATE audit_events SET sequence = 10 WHERE sequence = 5", ())
    result = _verify(populated)
    assert result["intact"] is False
    # The sequence check fires before the hash check (sequence is also hashed content).
    assert result["firstInvalidSequence"] == 10
    assert result["violation"] == "SEQUENCE_GAP"


def test_inserted_forged_record_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    raw_db(
        "INSERT INTO audit_events (sequence, event_id, hash_version, event_type, actor_id, "
        "resource_type, resource_id, payload, payload_salts, payload_commitments, "
        "occurred_at, recorded_at, prev_hash, hash) "
        "VALUES (6, 'x', 2, 'FORGED', 'mallory', 'ACCOUNT', 'a', '{}', '{}', '{}', "
        "'2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z', ?, ?)",
        ("0" * 64, "1" * 64),
    )
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 6


def test_tampering_is_reported_as_first_of_several_violations(
    populated: TestClient, raw_db: RawDb
) -> None:
    raw_db("UPDATE audit_events SET actor_id = 'x' WHERE sequence = 4", ())
    raw_db("UPDATE audit_events SET actor_id = 'y' WHERE sequence = 2", ())
    assert _verify(populated)["firstInvalidSequence"] == 2


def test_known_limitation_tail_truncation_is_not_detected(
    populated: TestClient, raw_db: RawDb
) -> None:
    """Documented limitation: deleting the newest records leaves a self-consistent chain.

    Detecting this needs an externally stored head hash/checkpoint (see docs).
    """
    raw_db("DELETE FROM audit_events WHERE sequence > 3", ())
    result = _verify(populated)
    assert result["intact"] is True
    assert result["recordsChecked"] == 3


# ------------------------------------------------------------------ HMAC hardening
def test_hmac_prevents_attacker_from_recomputing_a_consistent_chain(
    db_path: str, make_event: MakeEvent, client_factory: Callable[..., TestClient]
) -> None:
    client = client_factory(db_path, hmac_key=b"server-secret")
    for _ in range(3):
        client.post("/audit/events", json=make_event())
    assert _verify(client)["intact"] is True

    # Attacker without the key rewrites record 2 and recomputes plain SHA-256 hashes.
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("UPDATE audit_events SET actor_id = 'mallory' WHERE sequence = 2")
    row = conn.execute("SELECT * FROM audit_events WHERE sequence = 2").fetchone()
    conn.execute(
        "UPDATE audit_events SET hash = ? WHERE sequence = 2",
        (compute_hash(row_to_record(row)),),
    )
    conn.commit()
    conn.close()

    result = _verify(client)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 2
    assert result["violation"] == "HASH_MISMATCH"


def test_verifying_with_the_wrong_key_fails(
    db_path: str, make_event: MakeEvent, client_factory: Callable[..., TestClient]
) -> None:
    writer = client_factory(db_path, hmac_key=b"right")
    writer.post("/audit/events", json=make_event())
    reader = TestClient(create_app(Settings(db_path=db_path, hmac_key=b"wrong")))
    assert _verify(reader)["intact"] is False


# --------------------------------------------------------------------- concurrency
def test_concurrent_appends_never_fork_the_chain(db_path: str) -> None:
    service = EventService(EventRepository(Database(db_path)))

    def write(i: int) -> int:
        event = AuditEventIn(
            eventType="E", actorId=f"a{i}", resourceType="R", resourceId="r", payload={"i": i}
        )
        return int(service.write_event(event)["sequence"])

    with ThreadPoolExecutor(max_workers=8) as pool:
        sequences = list(pool.map(write, range(60)))

    assert sorted(sequences) == list(range(1, 61))  # unique, gap-free
    client = TestClient(create_app(Settings(db_path=db_path)))
    result = _verify(client)
    assert result["intact"] is True
    assert result["recordsChecked"] == 60
