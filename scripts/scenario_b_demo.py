"""Scenario B walk-through against a running server: redaction, retention, export.

Start the server with the three roles configured and a fresh database first:

    set AUDIT_DB_PATH=demo_b.db         (PowerShell: $env:AUDIT_DB_PATH="demo_b.db")
    set AUDIT_ADMIN_TOKEN=demo-token
    set AUDIT_WRITER_TOKEN=demo-writer
    set AUDIT_AUDITOR_TOKENS=regulator-1:demo-auditor
    uvicorn auditlog.main:app_factory --factory

then:  python scripts/scenario_b_demo.py --token demo-token
"""

from __future__ import annotations

import argparse
import json
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from verify_bundle import verify_bundle  # same folder (scripts/)


def call(
    base: str,
    method: str,
    path: str,
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> Any:
    all_headers = {"Content-Type": "application/json", **(headers or {})}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=all_headers)  # noqa: S310
    # local demo tool talking to a server the user started themselves (http://127.0.0.1)
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise SystemExit(
            f"{method} {path} -> HTTP {exc.code}: {exc.read().decode()}\n"
            "(401 = wrong token, 403 = that role is not configured on the server; "
            "see the start-up commands at the top of this file)"
        ) from None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--token", required=True, help="the server's AUDIT_ADMIN_TOKEN")
    parser.add_argument("--writer-token", default="demo-writer")
    parser.add_argument("--auditor-token", default="demo-auditor")
    args = parser.parse_args()
    base = args.base
    admin = {"X-Admin-Token": args.token}
    writer = {"X-Writer-Token": args.writer_token}
    auditor = {"X-Auditor-Token": args.auditor_token}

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
            writer,
        )
    print("1. wrote 3 events that contain an account number")

    print("2. verify:", call(base, "GET", "/audit/verify")["intact"])

    redaction = call(
        base,
        "POST",
        "/audit/redactions",
        {"sequence": 2, "fields": ["accountNumber"], "reason": "GDPR request", "actorId": "dpo"},
        admin,
    )
    print("3. redacted accountNumber of record 2 ->", redaction)
    record2 = call(base, "GET", "/audit/events?limit=2", headers=auditor)["items"][1]
    print("   record 2 payload now:", record2["payload"], "redacted:", record2["redactedFields"])
    print("   verify after redaction:", call(base, "GET", "/audit/verify")["intact"])

    bundle = call(base, "GET", "/audit/export?resourceId=acct-42", headers=auditor)
    path = Path(tempfile.gettempdir()) / "audit_bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    print(f"4. exported {len(bundle['records'])} records to {path}")
    errors, warnings = verify_bundle(bundle)
    print("   offline bundle verification:", "OK" if not errors else errors, warnings or "")

    result = call(base, "POST", "/audit/retention/archive", {"retentionDays": 0}, admin)
    print("5. archived everything older than 0 days ->", result)
    print("   verify (from checkpoint):", call(base, "GET", "/audit/verify"))
    print("   verify (full):", call(base, "GET", "/audit/verify?includeArchived=true"))


if __name__ == "__main__":
    main()
