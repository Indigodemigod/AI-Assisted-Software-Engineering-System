"""Inspect and tamper with the SQLite file directly - what an attacker or careless DBA could do.

This bypasses the API on purpose; it exists so you can *see* the service detect the changes.

    python scripts/db_tool.py show                       # list live records
    python scripts/db_tool.py show --archive             # list archived records + checkpoints
    python scripts/db_tool.py edit-actor 2               # change actorId of record 2
    python scripts/db_tool.py edit-payload 2 n           # change the VALUE of payload field n
    python scripts/db_tool.py delete 3                   # delete record 3
    python scripts/db_tool.py delete-after 3             # delete every record after 3 (tail)
    python scripts/db_tool.py erase-field 2 account      # erase value+salt, NO redaction event
    python scripts/db_tool.py edit-archived 2            # change actorId of an ARCHIVED record
    python scripts/db_tool.py drop-checkpoints           # delete the archive checkpoint rows

Database path: --db PATH, else $AUDIT_DB_PATH, else auditlog.db
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3


def _connect(path: str) -> sqlite3.Connection:
    if not os.path.exists(path):
        raise SystemExit(f"database file not found: {path}")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def show(conn: sqlite3.Connection, archive: bool) -> None:
    tables = [("audit_events_archive", "ARCHIVED")] if archive else [("audit_events", "LIVE")]
    for table, label in tables:
        rows = conn.execute(
            f"SELECT sequence, event_type, actor_id, resource_id, payload, hash FROM {table} "  # noqa: S608  # nosec B608
            "ORDER BY sequence"
        ).fetchall()
        print(f"--- {label} records ({len(rows)}) ---")
        for r in rows:
            print(
                f"#{r['sequence']:<3} {r['event_type']:<18} actor={r['actor_id']:<10} "
                f"resource={r['resource_id']:<10} hash={r['hash'][:10]}...  payload={r['payload']}"
            )
    if archive:
        cps = conn.execute("SELECT * FROM chain_checkpoints ORDER BY id").fetchall()
        print(f"--- checkpoints ({len(cps)}) ---")
        for c in cps:
            print(
                f"through #{c['through_sequence']}  hash={c['through_hash'][:10]}...  "
                f"records={c['record_count']}"
            )


def _require_changed(cursor: sqlite3.Cursor, what: str) -> None:
    if cursor.rowcount == 0:
        raise SystemExit(f"nothing changed: {what} not found")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--db", default=os.environ.get("AUDIT_DB_PATH", "auditlog.db"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("show")
    p.add_argument("--archive", action="store_true")
    for name in ("edit-actor", "delete", "delete-after", "edit-archived"):
        sub.add_parser(name).add_argument("sequence", type=int)
    for name in ("edit-payload", "erase-field"):
        p = sub.add_parser(name)
        p.add_argument("sequence", type=int)
        p.add_argument("field")
    sub.add_parser("drop-checkpoints")
    args = parser.parse_args()

    conn = _connect(args.db)
    if args.cmd == "show":
        show(conn, args.archive)
        return

    if args.cmd == "edit-actor":
        cur = conn.execute(
            "UPDATE audit_events SET actor_id = actor_id || '-HACKED' WHERE sequence = ?",
            (args.sequence,),
        )
        _require_changed(cur, f"live record {args.sequence}")
    elif args.cmd == "edit-archived":
        cur = conn.execute(
            "UPDATE audit_events_archive SET actor_id = actor_id || '-HACKED' WHERE sequence = ?",
            (args.sequence,),
        )
        _require_changed(cur, f"archived record {args.sequence}")
    elif args.cmd == "delete":
        cur = conn.execute("DELETE FROM audit_events WHERE sequence = ?", (args.sequence,))
        _require_changed(cur, f"live record {args.sequence}")
    elif args.cmd == "delete-after":
        cur = conn.execute("DELETE FROM audit_events WHERE sequence > ?", (args.sequence,))
        print(f"deleted {cur.rowcount} record(s)")
    elif args.cmd in ("edit-payload", "erase-field"):
        row = conn.execute(
            "SELECT payload, payload_salts FROM audit_events WHERE sequence = ?", (args.sequence,)
        ).fetchone()
        if row is None:
            raise SystemExit(f"live record {args.sequence} not found")
        payload, salts = json.loads(row["payload"]), json.loads(row["payload_salts"])
        if args.field not in payload:
            raise SystemExit(f"field '{args.field}' not in payload {list(payload)}")
        if args.cmd == "edit-payload":
            payload[args.field] = "TAMPERED"
        else:
            del payload[args.field]
            salts.pop(args.field, None)
        conn.execute(
            "UPDATE audit_events SET payload = ?, payload_salts = ? WHERE sequence = ?",
            (json.dumps(payload), json.dumps(salts), args.sequence),
        )
    elif args.cmd == "drop-checkpoints":
        conn.execute("DELETE FROM chain_checkpoints")
    conn.commit()
    print(f"done: {args.cmd}")


if __name__ == "__main__":
    main()
