"""SQLite connection handling and schema."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_EVENT_COLUMNS_DDL = """
    sequence            INTEGER PRIMARY KEY,
    event_id            TEXT    NOT NULL UNIQUE,
    hash_version        INTEGER NOT NULL,
    event_type          TEXT    NOT NULL,
    actor_id            TEXT    NOT NULL,
    resource_type       TEXT    NOT NULL,
    resource_id         TEXT    NOT NULL,
    payload             TEXT    NOT NULL,
    payload_salts       TEXT    NOT NULL,
    payload_commitments TEXT    NOT NULL,
    occurred_at         TEXT    NOT NULL,
    recorded_at         TEXT    NOT NULL,
    prev_hash           TEXT    NOT NULL,
    hash                TEXT    NOT NULL
"""

SCHEMA = f"""
-- live records (the active part of the chain)
CREATE TABLE IF NOT EXISTS audit_events ({_EVENT_COLUMNS_DDL});
CREATE INDEX IF NOT EXISTS idx_events_actor    ON audit_events (actor_id, sequence);
CREATE INDEX IF NOT EXISTS idx_events_resource
    ON audit_events (resource_type, resource_id, sequence);
CREATE INDEX IF NOT EXISTS idx_events_type     ON audit_events (event_type, sequence);
CREATE INDEX IF NOT EXISTS idx_events_occurred ON audit_events (occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_recorded ON audit_events (recorded_at);

-- records moved out of the live table by the retention policy (kept, never deleted)
CREATE TABLE IF NOT EXISTS audit_events_archive ({_EVENT_COLUMNS_DDL},
    archived_at         TEXT    NOT NULL
);

-- "everything up to through_sequence was archived and its last hash was through_hash"
CREATE TABLE IF NOT EXISTS chain_checkpoints (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    through_sequence INTEGER NOT NULL,
    through_hash     TEXT    NOT NULL,
    record_count     INTEGER NOT NULL,
    cutoff           TEXT    NOT NULL,
    created_at       TEXT    NOT NULL
);
"""


class Database:
    """Creates connections and makes sure the schema exists."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = str(db_path)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        # isolation_level=None -> transactions are controlled explicitly (BEGIN IMMEDIATE).
        conn = sqlite3.connect(self._db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
        finally:
            conn.close()
