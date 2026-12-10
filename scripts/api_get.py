"""GET one path from a running server with the auditor token and pretty-print the JSON.

A browser address bar cannot send the ``X-Auditor-Token`` header, so use this instead:

    python scripts/api_get.py "/audit/events?actorId=alice"
    python scripts/api_get.py "/audit/verify"
    python scripts/api_get.py "/audit/export?resourceId=acct-1001" > bundle.json

Defaults match the demo server settings in docs/manual-testing-guide.md.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", help='e.g. "/audit/events?actorId=alice"')
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--auditor-token", default="demo-auditor")
    args = parser.parse_args()

    req = urllib.request.Request(  # noqa: S310
        args.base + args.path, headers={"X-Auditor-Token": args.auditor_token}
    )
    try:
        # local helper talking to a server the user started themselves (http://127.0.0.1)
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            body = resp.read()
    except urllib.error.HTTPError as exc:
        print(f"HTTP {exc.code}: {exc.read().decode()}", file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(json.loads(body), indent=2))


if __name__ == "__main__":
    main()
