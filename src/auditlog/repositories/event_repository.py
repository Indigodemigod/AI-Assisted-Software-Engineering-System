"""Data access for audit events.

Every write runs inside a ``BEGIN IMMEDIATE`` transaction so reading the chain head and writing
the next record is atomic: two concurrent writers can never fork the chain.

The repository knows nothing about hashing. Services pass callbacks that receive the current
chain head and return the complete record to store.

Mutations that exist (all audited by an event appended in the *same* transaction):

* ``append``        - add a record (the normal write)
* ``redact``        - erase chosen payload values + salts of one record (hashed data untouched)
* ``archive_before``- move old records to the archive table and store a checkpoint
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from datetime import datetime
from typing import Any, NamedTuple

from auditlog.core.commitments import redacted_fields
from auditlog.core.hashing import canonical_json, format_timestamp
from auditlog.errors import InvalidRequestError, NotFoundError
from auditlog.repositories.database import Database

_COLUMNS = (
    "sequence, event_id, hash_version, event_type, actor_id, resource_type, resource_id, "
    "payload, payload_salts, payload_commitments, occurred_at, recorded_at, prev_hash, hash"
)
_PLACEHOLDERS = ",".join("?" * 14)
# live + archived records as a single source (sequence is unique across both tables)
_ALL_SOURCE = (
    f"(SELECT {_COLUMNS} FROM audit_events "  # noqa: S608  # nosec B608
    f"UNION ALL SELECT {_COLUMNS} FROM audit_events_archive) AS all_events"  # noqa: S608  # nosec B608
)
_TABLES = ("audit_events", "audit_events_archive")  # the only table names ever interpolated


class ChainHead(NamedTuple):
    """The newest record of the chain (what the next record must link to)."""

    sequence: int
    hash: str


class ArchiveInfo(NamedTuple):
    through_sequence: int
    through_hash: str
    record_count: int
    cutoff: str


def row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a DB row to the camelCase record dict used by hashing and the API."""
    payload = json.loads(row["payload"])
    commitments = json.loads(row["payload_commitments"])
    return {
        "hashVersion": row["hash_version"],
        "sequence": row["sequence"],
        "eventId": row["event_id"],
        "eventType": row["event_type"],
        "actorId": row["actor_id"],
        "resourceType": row["resource_type"],
        "resourceId": row["resource_id"],
        "payload": payload,
        "payloadSalts": json.loads(row["payload_salts"]),
        "payloadCommitments": commitments,
        "redactedFields": redacted_fields(payload, commitments),
        "occurredAt": row["occurred_at"],
        "recordedAt": row["recorded_at"],
        "prevHash": row["prev_hash"],
        "hash": row["hash"],
    }


def _insert(conn: sqlite3.Connection, record: dict[str, Any], table: str = "audit_events") -> None:
    if table not in _TABLES:  # the table name is interpolated below, so whitelist it
        raise ValueError(f"unknown table {table!r}")
    conn.execute(
        f"INSERT INTO {table} ({_COLUMNS}) VALUES ({_PLACEHOLDERS})",  # noqa: S608  # nosec B608
        (
            record["sequence"],
            record["eventId"],
            record["hashVersion"],
            record["eventType"],
            record["actorId"],
            record["resourceType"],
            record["resourceId"],
            canonical_json(record["payload"]).decode("utf-8"),
            canonical_json(record["payloadSalts"]).decode("utf-8"),
            canonical_json(record["payloadCommitments"]).decode("utf-8"),
            record["occurredAt"],
            record["recordedAt"],
            record["prevHash"],
            record["hash"],
        ),
    )


def _live_head(conn: sqlite3.Connection) -> ChainHead | None:
    last = conn.execute(
        "SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    return None if last is None else ChainHead(last["sequence"], last["hash"])


def _append(
    conn: sqlite3.Connection, build_record: Callable[[ChainHead | None], dict[str, Any]]
) -> dict[str, Any]:
    record = build_record(_live_head(conn))
    _insert(conn, record)
    return record


class EventRepository:
    def __init__(self, database: Database) -> None:
        self._db = database

    # ------------------------------------------------------------------ writes
    def append(self, build_record: Callable[[ChainHead | None], dict[str, Any]]) -> dict[str, Any]:
        """Atomically build and store the next record of the chain, then return it."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                record = _append(conn, build_record)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return record

    def redact(
        self,
        sequence: int,
        fields: list[str],
        build_event: Callable[[ChainHead | None], dict[str, Any]],
    ) -> dict[str, Any]:
        """Erase ``fields`` (value + salt) of one record and append the audit event, atomically.

        The commitments - and therefore the record hash - are left untouched.
        """
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                table = self._table_of(conn, sequence)
                row = conn.execute(
                    f"SELECT payload, payload_salts FROM {table} WHERE sequence = ?",  # noqa: S608  # nosec B608
                    (sequence,),
                ).fetchone()
                payload = json.loads(row["payload"])
                salts = json.loads(row["payload_salts"])
                for field in fields:
                    if field not in payload:
                        raise InvalidRequestError(
                            f"field '{field}' is not present (unknown or already redacted)"
                        )
                    del payload[field]
                    salts.pop(field, None)
                conn.execute(
                    f"UPDATE {table} SET payload = ?, payload_salts = ? WHERE sequence = ?",  # noqa: S608  # nosec B608
                    (
                        canonical_json(payload).decode("utf-8"),
                        canonical_json(salts).decode("utf-8"),
                        sequence,
                    ),
                )
                event = _append(conn, build_event)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return event

    def archive_before(
        self,
        cutoff: str,
        archived_at: str,
        build_event: Callable[[ChainHead, ArchiveInfo], dict[str, Any]],
    ) -> tuple[ArchiveInfo, dict[str, Any]] | None:
        """Archive the oldest records (``recorded_at < cutoff``) and append a ``RETENTION`` event.

        Only a *prefix* of the chain is archived, so the live chain stays contiguous. The
        checkpoint (last archived sequence + hash) lets verification start right after it.
        Returns ``None`` when there is nothing to archive.
        """
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                head = _live_head(conn)
                first_recent = conn.execute(
                    "SELECT MIN(sequence) AS s FROM audit_events WHERE recorded_at >= ?", (cutoff,)
                ).fetchone()["s"]
                first_live = conn.execute("SELECT MIN(sequence) AS s FROM audit_events").fetchone()[
                    "s"
                ]
                if head is None or first_live is None:
                    conn.execute("ROLLBACK")
                    return None
                through = head.sequence if first_recent is None else first_recent - 1
                if through < first_live:
                    conn.execute("ROLLBACK")
                    return None

                through_hash = conn.execute(
                    "SELECT hash FROM audit_events WHERE sequence = ?", (through,)
                ).fetchone()["hash"]
                count = conn.execute(
                    "SELECT COUNT(*) AS c FROM audit_events WHERE sequence <= ?", (through,)
                ).fetchone()["c"]
                info = ArchiveInfo(through, through_hash, count, cutoff)

                conn.execute(
                    f"INSERT INTO audit_events_archive ({_COLUMNS}, archived_at) "  # noqa: S608  # nosec B608
                    f"SELECT {_COLUMNS}, ? FROM audit_events WHERE sequence <= ?",  # noqa: S608  # nosec B608
                    (archived_at, through),
                )
                conn.execute("DELETE FROM audit_events WHERE sequence <= ?", (through,))
                conn.execute(
                    "INSERT INTO chain_checkpoints "
                    "(through_sequence, through_hash, record_count, cutoff, created_at) "
                    "VALUES (?,?,?,?,?)",
                    (through, through_hash, count, cutoff, archived_at),
                )
                event = build_event(head, info)
                _insert(conn, event)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return info, event

    @staticmethod
    def _table_of(conn: sqlite3.Connection, sequence: int) -> str:
        for table in _TABLES:
            found = conn.execute(
                f"SELECT 1 FROM {table} WHERE sequence = ?",  # noqa: S608  # nosec B608
                (sequence,),
            ).fetchone()
            if found:
                return table
        raise NotFoundError(f"no record with sequence {sequence}")

    # ------------------------------------------------------------------- reads
    def get_record(self, sequence: int) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            row = conn.execute(
                f"SELECT {_COLUMNS} FROM {_ALL_SOURCE} WHERE sequence = ?",  # noqa: S608  # nosec B608
                (sequence,),
            ).fetchone()
        return None if row is None else row_to_record(row)

    def head(self) -> ChainHead | None:
        with self._db.connect() as conn:
            return _live_head(conn)

    def latest_checkpoint(self) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT through_sequence, through_hash, record_count, cutoff, created_at "
                "FROM chain_checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return None if row is None else dict(row)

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
        include_archived: bool = False,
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
        source = _ALL_SOURCE if include_archived else "audit_events"
        # `clauses` only ever contains fixed column names chosen above (never user input);
        # every user-supplied value is passed as a bound parameter.
        sql = (
            f"SELECT {_COLUMNS} FROM {source} WHERE {' AND '.join(clauses)} "  # noqa: S608  # nosec B608
            "ORDER BY sequence ASC LIMIT ?"
        )
        with self._db.connect() as conn:
            return [row_to_record(r) for r in conn.execute(sql, params).fetchall()]

    def iter_all(
        self, batch_size: int = 1000, include_archived: bool = False
    ) -> Iterator[dict[str, Any]]:
        """Stream every record in sequence order (used by chain verification)."""
        source = _ALL_SOURCE if include_archived else "audit_events"
        last_seen = 0
        while True:
            with self._db.connect() as conn:
                rows = conn.execute(
                    f"SELECT {_COLUMNS} FROM {source} "  # noqa: S608  # nosec B608
                    "WHERE sequence > ? ORDER BY sequence ASC LIMIT ?",
                    (last_seen, batch_size),
                ).fetchall()
            if not rows:
                return
            for row in rows:
                yield row_to_record(row)
            last_seen = rows[-1]["sequence"]

    def records_for_export(
        self, actor_id: str | None, resource_id: str | None
    ) -> list[dict[str, Any]]:
        """All records (live + archived) matching the given actor and/or resource."""
        clauses: list[str] = []
        params: list[Any] = []
        if actor_id is not None:
            clauses.append("actor_id = ?")
            params.append(actor_id)
        if resource_id is not None:
            clauses.append("resource_id = ?")
            params.append(resource_id)
        sql = (
            f"SELECT {_COLUMNS} FROM {_ALL_SOURCE} "  # noqa: S608  # nosec B608
            f"WHERE {' AND '.join(clauses)} ORDER BY sequence ASC"
        )
        with self._db.connect() as conn:
            return [row_to_record(r) for r in conn.execute(sql, params).fetchall()]

    def link_stubs(self, first: int, last: int) -> list[dict[str, Any]]:
        """``{sequence, hash, prevHash}`` (no content) of every record in ``[first, last]``."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT sequence, hash, prev_hash FROM "  # noqa: S608  # nosec B608
                f"{_ALL_SOURCE} WHERE sequence BETWEEN ? AND ? ORDER BY sequence ASC",
                (first, last),
            ).fetchall()
        return [
            {"sequence": r["sequence"], "hash": r["hash"], "prevHash": r["prev_hash"]} for r in rows
        ]
