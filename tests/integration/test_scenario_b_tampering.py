"""Attacks against the redaction and retention machinery, performed directly in SQLite."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient

MakeEvent = Callable[..., dict[str, Any]]
RawDb = Callable[[str, tuple[Any, ...]], None]
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token"}  # matches the `client` fixture's settings


@pytest.fixture
def populated(client: TestClient, make_event: MakeEvent) -> TestClient:
    for i in range(1, 6):
        client.post(
            "/audit/events",
            json=make_event(resourceId=f"acct-{i}", payload={"account": f"num-{i}", "n": i}),
        )
    return client


def _verify(client: TestClient, full: bool = False) -> dict[str, Any]:
    body: dict[str, Any] = client.get(
        "/audit/verify", params={"includeArchived": str(full).lower()}
    ).json()
    return body


def _redact(client: TestClient, sequence: int, field: str) -> None:
    r = client.post(
        "/audit/redactions",
        json={"sequence": sequence, "fields": [field], "reason": "r", "actorId": "dpo"},
        headers=ADMIN_HEADERS,
    )
    assert r.status_code == 200


def _archive_all(client: TestClient) -> None:
    r = client.post("/audit/retention/archive", json={"retentionDays": 0}, headers=ADMIN_HEADERS)
    assert r.status_code == 200


# ---------------------------------------------------------------------------- redaction attacks
def test_silently_erasing_a_value_without_a_redaction_event_is_detected(
    populated: TestClient, db_path: str
) -> None:
    """An attacker deleting evidence by making it look like a redaction (value + salt removed)."""
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT payload, payload_salts FROM audit_events WHERE sequence = 2"
    ).fetchone()
    payload, salts = json.loads(row[0]), json.loads(row[1])
    del payload["account"], salts["account"]
    conn.execute(
        "UPDATE audit_events SET payload = ?, payload_salts = ? WHERE sequence = 2",
        (json.dumps(payload), json.dumps(salts)),
    )
    conn.commit()
    conn.close()
    result = _verify(populated)
    assert result["intact"] is False
    assert result["firstInvalidSequence"] == 2
    assert result["violation"] == "REDACTION_NOT_RECORDED"


def test_changing_a_value_after_redaction_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    _redact(populated, 2, "account")
    raw_db(
        "UPDATE audit_events SET payload = ? WHERE sequence = 2",
        (json.dumps({"n": 2, "account": "forged"}),),
    )
    result = _verify(populated)
    assert result["intact"] is False
    assert result["violation"] == "HASH_MISMATCH"


def test_editing_a_commitment_is_detected(populated: TestClient, db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT payload_commitments FROM audit_events WHERE sequence = 3").fetchone()
    commitments = json.loads(row[0])
    commitments["n"] = "0" * 64
    conn.execute(
        "UPDATE audit_events SET payload_commitments = ? WHERE sequence = 3",
        (json.dumps(commitments),),
    )
    conn.commit()
    conn.close()
    result = _verify(populated)
    assert (result["firstInvalidSequence"], result["violation"]) == (3, "HASH_MISMATCH")


def test_deleting_the_redaction_event_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    _redact(populated, 2, "account")  # becomes sequence 6
    raw_db("DELETE FROM audit_events WHERE sequence = 6", ())
    # tail truncation of the event itself is not detectable by the chain alone...
    result = _verify(populated)
    # ...but the erased value is now unexplained, which IS detected
    assert result["intact"] is False
    assert result["violation"] == "REDACTION_NOT_RECORDED"


# ---------------------------------------------------------------------------- retention attacks
def test_editing_an_archived_record_is_caught_by_full_verification(
    populated: TestClient, raw_db: RawDb
) -> None:
    _archive_all(populated)
    raw_db("UPDATE audit_events_archive SET actor_id = 'mallory' WHERE sequence = 2", ())

    assert _verify(populated)["intact"] is True  # default (live) scope does not re-read the archive
    full = _verify(populated, full=True)
    assert full["intact"] is False
    assert (full["firstInvalidSequence"], full["violation"]) == (2, "HASH_MISMATCH")


def test_deleting_an_archived_record_is_caught_by_full_verification(
    populated: TestClient, raw_db: RawDb
) -> None:
    _archive_all(populated)
    raw_db("DELETE FROM audit_events_archive WHERE sequence = 3", ())
    full = _verify(populated, full=True)
    assert (full["firstInvalidSequence"], full["violation"]) == (4, "SEQUENCE_GAP")


def test_removing_the_checkpoint_row_is_detected(populated: TestClient, raw_db: RawDb) -> None:
    _archive_all(populated)
    raw_db("DELETE FROM chain_checkpoints", ())
    result = _verify(populated)
    assert result["intact"] is False
    assert result["violation"] == "SEQUENCE_GAP"  # live chain no longer starts at sequence 1


def test_tampering_with_the_checkpoint_hash_is_detected(
    populated: TestClient, raw_db: RawDb
) -> None:
    _archive_all(populated)
    raw_db("UPDATE chain_checkpoints SET through_hash = ?", ("f" * 64,))
    result = _verify(populated)
    assert result["intact"] is False
    assert result["violation"] == "PREV_HASH_MISMATCH"


def test_forged_checkpoint_used_to_hide_deleted_records_is_detected(
    populated: TestClient, raw_db: RawDb, db_path: str
) -> None:
    """Attacker deletes records 1-3 from the live table and invents a matching checkpoint."""
    conn = sqlite3.connect(db_path)
    through_hash = conn.execute("SELECT hash FROM audit_events WHERE sequence = 3").fetchone()[0]
    conn.execute("DELETE FROM audit_events WHERE sequence <= 3")
    conn.execute(
        "INSERT INTO chain_checkpoints (through_sequence, through_hash, record_count, cutoff, "
        "created_at) VALUES (3, ?, 3, 'x', 'x')",
        (through_hash,),
    )
    conn.commit()
    conn.close()

    result = _verify(populated)
    assert result["intact"] is False
    assert result["violation"] == "CHECKPOINT_NOT_ANCHORED"


def test_redaction_inside_the_archive_is_handled(populated: TestClient) -> None:
    _archive_all(populated)
    _redact(populated, 2, "account")  # target lives in the archive table
    assert _verify(populated)["intact"] is True
    full = _verify(populated, full=True)
    assert full["intact"] is True
    assert full["redactedFieldCount"] == 1
