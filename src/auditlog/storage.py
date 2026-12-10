"""SQLite storage for the audit log.

Append is the only write operation exposed. It runs inside a ``BEGIN IMMEDIATE`` transaction so
that reading the chain head and inserting the next record is atomic: two concurrent writers
can never produce a forked chain (and ``sequence`` is a PRIMARY KEY as a second safety net).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from auditlog.hashing import (
    GENESIS_HASH,
    HASH_VERSION,
    canonical_json,
    compute_hash,
    format_timestamp,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    sequence      INTEGER PRIMARY KEY,
    event_id      TEXT    NOT NULL UNIQUE,
    hash_version  INTEGER NOT NULL,
    event_type    TEXT    NOT NULL,
    actor_id      TEXT    NOT NULL,
    resource_type TEXT    NOT NULL,
    resource_id   TEXT    NOT NULL,
    payload       TEXT    NOT NULL,
    occurred_at   TEXT    NOT NULL,
    recorded_at   TEXT    NOT NULL,
    prev_hash     TEXT    NOT NULL,
    hash          TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_actor    ON audit_events (actor_id, sequence);
CREATE INDEX IF NOT EXISTS idx_events_resource
    ON audit_events (resource_type, resource_id, sequence);
CREATE INDEX IF NOT EXISTS idx_events_type     ON audit_events (event_type, sequence);
CREATE INDEX IF NOT EXISTS idx_events_occurred ON audit_events (occurred_at);
"""

_COLUMNS = (
    "sequence, event_id, hash_version, event_type, actor_id, resource_type, resource_id, "
    "payload, occurred_at, recorded_at, prev_hash, hash"
)


def row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a DB row to the camelCase record dict used by hashing and the API."""
    return {
        "hashVersion": row["hash_version"],
        "sequence": row["sequence"],
        "eventId": row["event_id"],
        "eventType": row["event_type"],
        "actorId": row["actor_id"],
        "resourceType": row["resource_type"],
        "resourceId": row["resource_id"],
        "payload": json.loads(row["payload"]),
        "occurredAt": row["occurred_at"],
        "recordedAt": row["recorded_at"],
        "prevHash": row["prev_hash"],
        "hash": row["hash"],
    }


class AuditStore:
    """Thin repository around the SQLite file."""

    def __init__(self, db_path: str | Path, hmac_key: bytes | None = None) -> None:
        self._db_path = str(db_path)
        self._hmac_key = hmac_key
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    @property
    def hmac_key(self) -> bytes | None:
        return self._hmac_key

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        # isolation_level=None -> we control transactions explicitly (BEGIN IMMEDIATE).
        conn = sqlite3.connect(self._db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------------ writes
    def append(
        self,
        *,
        event_type: str,
        actor_id: str,
        resource_type: str,
        resource_id: str,
        payload: dict[str, Any],
        occurred_at: datetime | None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically append one record to the chain and return it."""
        recorded = now or datetime.now(UTC)
        recorded_str = format_timestamp(recorded)
        occurred_str = format_timestamp(occurred_at) if occurred_at else recorded_str
        # Normalize the payload exactly as it will be re-read from storage, so the hash
        # computed here always equals the hash recomputed during verification.
        payload_text = canonical_json(payload).decode("utf-8")
        stored_payload = json.loads(payload_text)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute(
                    "SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                sequence = 1 if last is None else last["sequence"] + 1
                prev_hash = GENESIS_HASH if last is None else last["hash"]

                record: dict[str, Any] = {
                    "hashVersion": HASH_VERSION,
                    "sequence": sequence,
                    "eventId": str(uuid.uuid4()),
                    "eventType": event_type,
                    "actorId": actor_id,
                    "resourceType": resource_type,
                    "resourceId": resource_id,
                    "payload": stored_payload,
                    "occurredAt": occurred_str,
                    "recordedAt": recorded_str,
                    "prevHash": prev_hash,
                }
                record["hash"] = compute_hash(record, self._hmac_key)

                conn.execute(
                    # _COLUMNS is a module constant; all values are bound parameters.
                    f"INSERT INTO audit_events ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",  # noqa: S608  # nosec B608
                    (
                        record["sequence"],
                        record["eventId"],
                        record["hashVersion"],
                        record["eventType"],
                        record["actorId"],
                        record["resourceType"],
                        record["resourceId"],
                        payload_text,
                        record["occurredAt"],
                        record["recordedAt"],
                        record["prevHash"],
                        record["hash"],
                    ),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return record

    # ------------------------------------------------------------------- reads
    def query(
        self,
        *,
        actor_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        event_type: str | None = None,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        after_sequence: int = 0,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return up to ``limit`` records with ``sequence > after_sequence`` (ascending)."""
        clauses = ["sequence > ?"]
        params: list[Any] = [after_sequence]
        for column, value in (
            ("actor_id", actor_id),
            ("resource_type", resource_type),
            ("resource_id", resource_id),
            ("event_type", event_type),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                params.append(value)
        if time_from is not None:
            clauses.append("occurred_at >= ?")
            params.append(format_timestamp(time_from))
        if time_to is not None:
            clauses.append("occurred_at < ?")
            params.append(format_timestamp(time_to))
        params.append(limit)
        # `clauses` only ever contains fixed column names chosen above (never user input);
        # every user-supplied value is passed as a bound parameter.
        sql = (
            f"SELECT {_COLUMNS} FROM audit_events WHERE {' AND '.join(clauses)} "  # noqa: S608  # nosec B608
            "ORDER BY sequence ASC LIMIT ?"
        )
        with self._connect() as conn:
            return [row_to_record(r) for r in conn.execute(sql, params).fetchall()]

    def iter_all(self, batch_size: int = 1000) -> Iterator[dict[str, Any]]:
        """Stream every record in sequence order (used by chain verification)."""
        last_seen = 0
        while True:
            with self._connect() as conn:
                rows = conn.execute(
                    f"SELECT {_COLUMNS} FROM audit_events "  # noqa: S608  # nosec B608
                    "WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
                    (last_seen, batch_size),
                ).fetchall()
            if not rows:
                return
            for row in rows:
                yield row_to_record(row)
            last_seen = rows[-1]["sequence"]
