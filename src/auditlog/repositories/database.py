"""SQLite connection handling and schema."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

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
