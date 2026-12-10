"""Data access for audit events.

Append is the only write operation. It runs inside a ``BEGIN IMMEDIATE`` transaction so that
reading the chain head and inserting the next record is atomic: two concurrent writers can never
produce a forked chain (``sequence`` is also a PRIMARY KEY as a second safety net).

The repository knows nothing about hashing. The service passes a ``build_record`` callback that
receives the current chain head and returns the complete record to store.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from datetime import datetime
from typing import Any, NamedTuple

from auditlog.core.hashing import canonical_json, format_timestamp
from auditlog.repositories.database import Database

_COLUMNS = (
    "sequence, event_id, hash_version, event_type, actor_id, resource_type, resource_id, "
    "payload, occurred_at, recorded_at, prev_hash, hash"
)


class ChainHead(NamedTuple):
    """The newest record of the chain (what the next record must link to)."""

    sequence: int
    hash: str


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


class EventRepository:
    def __init__(self, database: Database) -> None:
        self._db = database

    # ------------------------------------------------------------------ writes
    def append(self, build_record: Callable[[ChainHead | None], dict[str, Any]]) -> dict[str, Any]:
        """Atomically build and store the next record of the chain, then return it."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                last = conn.execute(
                    "SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
                ).fetchone()
                head = None if last is None else ChainHead(last["sequence"], last["hash"])
                record = build_record(head)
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
                        canonical_json(record["payload"]).decode("utf-8"),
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
        with self._db.connect() as conn:
            return [row_to_record(r) for r in conn.execute(sql, params).fetchall()]

    def iter_all(self, batch_size: int = 1000) -> Iterator[dict[str, Any]]:
        """Stream every record in sequence order (used by chain verification)."""
        last_seen = 0
        while True:
            with self._db.connect() as conn:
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
