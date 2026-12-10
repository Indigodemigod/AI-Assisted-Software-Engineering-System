"""Rough performance check of the service layer (no HTTP): append, query, verify, report.

    python scripts/perf_check.py [--count 5000]

It uses a throw-away SQLite file in a temp folder. The numbers depend on your machine; the point is
to see how each operation grows with the size of the log (see docs/05-testing-and-limitations.md).
"""

from __future__ import annotations

import argparse
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from auditlog.repositories.database import Database
from auditlog.repositories.event_repository import EventRepository
from auditlog.schemas.events import AuditEventIn
from auditlog.services.event_service import EventService
from auditlog.services.report_service import ReportService
from auditlog.services.verification_service import VerificationService


def timed(label: str, work: object) -> float:
    start = time.perf_counter()
    assert callable(work)  # noqa: S101  # dev tool, not part of the service
    result = work()
    elapsed = time.perf_counter() - start
    print(f"{label:<52} {elapsed * 1000:9.1f} ms" + (f"   ({result})" if result else ""))
    return elapsed


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=5000, help="number of events to append")
    count = parser.parse_args().count

    with tempfile.TemporaryDirectory() as folder:
        repo = EventRepository(Database(str(Path(folder) / "perf.db")))
        events = EventService(repo)
        verification = VerificationService(repo)
        reports = ReportService(repo, verification)

        def event(i: int) -> AuditEventIn:
            access = i % 2 == 0
            return AuditEventIn(
                eventType="ACCOUNT_DATA_ACCESSED" if access else "RECORD_UPDATED",
                actorId=f"user-{i % 50}",
                resourceType="ACCOUNT",
                resourceId=f"acct-{i % 100}",
                payload={"accessType": "VIEW", "purpose": "perf"} if access else {"n": i},
                occurredAt=datetime(2026, 1, 1, tzinfo=UTC),
            )

        def write_all() -> str:
            for i in range(count):
                events.write_event(event(i))
            return f"{count} events"

        elapsed = timed(f"append {count} events (one transaction each)", write_all)
        print(f"{'  -> throughput':<52} {count / elapsed:9.0f} events/s")

        timed(
            "query: one page of 200, filtered by resourceId",
            lambda: len(events.query_events(resource_id="acct-4", limit=200).items),
        )
        timed(
            "query: last page via cursor",
            lambda: len(events.query_events(limit=200, cursor=str(count - 200)).items),
        )
        timed("verify the whole chain (live)", lambda: verification.verify_chain().intact)
        timed(
            "report for one account (~1% of the log) + full verify",
            lambda: (
                reports.account_access_report(
                    account_id="acct-4", requested_by="perf"
                ).totalAccesses
            ),
        )


if __name__ == "__main__":
    main()
