"""Write a small, readable set of sample events to a running server (for manual testing).

python scripts/seed_demo.py [--base http://127.0.0.1:8000]
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request

EVENTS = [
    ("USER_LOGIN", "alice", "ACCOUNT", "acct-1001", {"ip": "10.0.0.1"}),
    (
        "RECORD_UPDATED",
        "alice",
        "ACCOUNT",
        "acct-1001",
        {"accountNumber": "1234-5678-0001", "note": "address changed"},
    ),
    ("USER_LOGIN", "bob", "ACCOUNT", "acct-2002", {"ip": "10.0.0.7"}),
    ("PERMISSION_GRANTED", "bob", "ACCOUNT", "acct-1001", {"role": "viewer"}),
    (
        "RECORD_UPDATED",
        "carol",
        "ACCOUNT",
        "acct-2002",
        {"accountNumber": "9999-8888-0002", "balance": 250.75},
    ),
]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--writer-token", default="demo-writer")
    args = parser.parse_args()
    for event_type, actor, res_type, res_id, payload in EVENTS:
        body = json.dumps(
            {
                "eventType": event_type,
                "actorId": actor,
                "resourceType": res_type,
                "resourceId": res_id,
                "payload": payload,
            }
        ).encode()
        req = urllib.request.Request(  # noqa: S310
            f"{args.base}/audit/events",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "X-Writer-Token": args.writer_token},
        )
        # local helper talking to a server the user started themselves
        try:
            with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
                rec = json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raise SystemExit(
                f"HTTP {exc.code}: {exc.read().decode()}\n"
                "(401 = wrong writer token, 403 = AUDIT_WRITER_TOKEN is not set on the server)"
            ) from None
        print(
            f"#{rec['sequence']} {event_type:<18} {actor:<6} {res_id}  hash={rec['hash'][:10]}..."
        )


if __name__ == "__main__":
    main()
