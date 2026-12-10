"""End-to-end tamper demo against a running server.

Usage (two terminals):

    # terminal 1 - start a fresh server
    set AUDIT_DB_PATH=demo.db            (PowerShell: $env:AUDIT_DB_PATH="demo.db")
    uvicorn auditlog.main:app_factory --factory

    # terminal 2
    python scripts/tamper_demo.py --db demo.db

Steps: write events -> query -> verify (intact) -> modify a row directly in SQLite ->
verify again (broken, with the first bad record and violation type).
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import urllib.request


def call(base: str, method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(  # noqa: S310
        base + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    # local demo tool talking to a server the user started themselves (http://127.0.0.1)
    with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
        return json.loads(resp.read())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--db", required=True, help="path to the SQLite file used by the server")
    parser.add_argument("--target", type=int, default=3, help="sequence number to tamper with")
    args = parser.parse_args()

    for i in range(1, 6):
        call(
            args.base,
            "POST",
            "/audit/events",
            {
                "eventType": "RECORD_UPDATED",
                "actorId": f"user-{i % 2}",
                "resourceType": "ACCOUNT",
                "resourceId": f"acct-{i}",
                "payload": {"field": "balance", "newValue": i * 100},
            },
        )
    print("1. wrote 5 events")

    page = call(args.base, "GET", "/audit/events?actorId=user-1&limit=10")
    print(f"2. query actorId=user-1 -> {len(page['items'])} events")

    print("3. verify (before tampering):", json.dumps(call(args.base, "GET", "/audit/verify")))

    conn = sqlite3.connect(args.db)
    conn.execute(
        "UPDATE audit_events SET payload = ? WHERE sequence = ?",
        (json.dumps({"field": "balance", "newValue": 1000000}), args.target),
    )
    conn.commit()
    conn.close()
    print(f"4. tampered with record {args.target} directly in the database")

    print("5. verify (after tampering):", json.dumps(call(args.base, "GET", "/audit/verify")))


if __name__ == "__main__":
    main()
