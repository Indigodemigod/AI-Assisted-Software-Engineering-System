"""Scenario B walk-through against a running server: redaction, retention, export.

Start the server with an admin token and a fresh database first:

    set AUDIT_DB_PATH=demo_b.db         (PowerShell: $env:AUDIT_DB_PATH="demo_b.db")
    set AUDIT_ADMIN_TOKEN=demo-token
    uvicorn auditlog.main:app_factory --factory

then:  python scripts/scenario_b_demo.py --token demo-token
"""

from __future__ import annotations

import argparse
import json
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from verify_bundle import verify_bundle  # same folder (scripts/)


def call(base: str, method: str, path: str, body: Any = None, token: str | None = None) -> Any:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Admin-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)  # noqa: S310
    # local demo tool talking to a server the user started themselves (http://127.0.0.1)
    with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
        return json.loads(resp.read())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--token", required=True, help="the server's AUDIT_ADMIN_TOKEN")
    args = parser.parse_args()
    base, token = args.base, args.token

    for i in range(1, 4):
        call(
            base,
            "POST",
            "/audit/events",
            {
                "eventType": "RECORD_UPDATED",
                "actorId": "user-1",
                "resourceType": "ACCOUNT",
                "resourceId": "acct-42",
                "payload": {"accountNumber": f"1234-5678-000{i}", "note": f"change {i}"},
            },
        )
    print("1. wrote 3 events that contain an account number")

    print("2. verify:", call(base, "GET", "/audit/verify")["intact"])

    redaction = call(
        base,
        "POST",
        "/audit/redactions",
        {"sequence": 2, "fields": ["accountNumber"], "reason": "GDPR request", "actorId": "dpo"},
        token,
    )
    print("3. redacted accountNumber of record 2 ->", redaction)
    record2 = call(base, "GET", "/audit/events?limit=2")["items"][1]
    print("   record 2 payload now:", record2["payload"], "redacted:", record2["redactedFields"])
    print("   verify after redaction:", call(base, "GET", "/audit/verify")["intact"])

    bundle = call(base, "GET", "/audit/export?resourceId=acct-42")
    path = Path(tempfile.gettempdir()) / "audit_bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    print(f"4. exported {len(bundle['records'])} records to {path}")
    errors, warnings = verify_bundle(bundle)
    print("   offline bundle verification:", "OK" if not errors else errors, warnings or "")

    result = call(base, "POST", "/audit/retention/archive", {"retentionDays": 0}, token)
    print("5. archived everything older than 0 days ->", result)
    print("   verify (from checkpoint):", call(base, "GET", "/audit/verify"))
    print("   verify (full):", call(base, "GET", "/audit/verify?includeArchived=true"))


if __name__ == "__main__":
    main()
