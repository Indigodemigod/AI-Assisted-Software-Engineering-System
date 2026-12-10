from __future__ import annotations

from typing import Any

from auditlog.core.access_report import summarize_accesses


def _rec(
    sequence: int,
    actor: str = "alice",
    at: str = "2026-01-10T10:00:00.000000Z",
    **payload: Any,
) -> dict[str, Any]:
    payload.setdefault("accessType", "VIEW")
    return {
        "sequence": sequence,
        "eventId": f"id-{sequence}",
        "actorId": actor,
        "payload": payload,
        "occurredAt": at,
    }


def test_empty_input_gives_zeroes() -> None:
    s = summarize_accesses([])
    assert s["totalAccesses"] == 0
    assert s["byActor"] == [] and s["accesses"] == [] and s["byAccessType"] == {}
    assert s["accessesWithoutPurpose"] == 0
    assert s["listsTruncated"] is False


def test_counts_per_type_and_per_actor() -> None:
    s = summarize_accesses(
        [
            _rec(1, "alice", purpose="p"),
            _rec(2, "alice", accessType="EXPORT", purpose="p"),
            _rec(3, "bob", accessType="SEARCH", purpose="p"),
            _rec(4, "alice", purpose="p"),
        ]
    )
    assert s["totalAccesses"] == 4
    assert s["byAccessType"] == {"EXPORT": 1, "SEARCH": 1, "VIEW": 2}
    alice, bob = s["byActor"]  # busiest actor first
    assert (alice["actorId"], alice["count"], alice["byType"]) == (
        "alice",
        3,
        {"VIEW": 2, "EXPORT": 1},
    )
    assert (bob["actorId"], bob["count"]) == ("bob", 1)


def test_actors_with_equal_counts_are_ordered_by_name() -> None:
    s = summarize_accesses([_rec(1, "zed"), _rec(2, "amy")])
    assert [a["actorId"] for a in s["byActor"]] == ["amy", "zed"]


def test_first_and_last_access_times_per_actor() -> None:
    s = summarize_accesses(
        [
            _rec(1, at="2026-01-12T00:00:00.000000Z"),
            _rec(2, at="2026-01-10T00:00:00.000000Z"),  # occurred earlier, recorded later
            _rec(3, at="2026-01-15T00:00:00.000000Z"),
        ]
    )
    actor = s["byActor"][0]
    assert actor["firstAccessAt"] == "2026-01-10T00:00:00.000000Z"
    assert actor["lastAccessAt"] == "2026-01-15T00:00:00.000000Z"


def test_accesses_without_a_purpose_are_counted_and_listed() -> None:
    s = summarize_accesses(
        [
            _rec(1, purpose="customer call"),
            _rec(2),  # none
            _rec(3, purpose="   "),  # blank counts as none
            _rec(4, purpose="fraud review"),
        ]
    )
    assert s["accessesWithoutPurpose"] == 2
    assert s["withoutPurposeSequences"] == [2, 3]
    by_seq = {a["sequence"]: a for a in s["accesses"]}
    assert by_seq[1]["purpose"] == "customer call"
    assert by_seq[2]["purpose"] is None


def test_entry_carries_fields_and_channel() -> None:
    s = summarize_accesses([_rec(1, fields=["balance", "address"], channel="portal", purpose="p")])
    entry = s["accesses"][0]
    assert entry["fields"] == ["balance", "address"]
    assert entry["channel"] == "portal"
    assert entry["accessType"] == "VIEW"


def test_lists_are_capped_but_counts_stay_complete() -> None:
    s = summarize_accesses([_rec(i) for i in range(1, 6)], max_listed=2)
    assert s["totalAccesses"] == 5
    assert s["byActor"][0]["count"] == 5
    assert s["accessesWithoutPurpose"] == 5  # count is complete ...
    assert len(s["accesses"]) == 2  # ... the lists are not
    assert s["withoutPurposeSequences"] == [1, 2]
    assert s["listsTruncated"] is True


def test_exactly_at_the_cap_is_not_truncated() -> None:
    s = summarize_accesses([_rec(1, purpose="p"), _rec(2, purpose="p")], max_listed=2)
    assert len(s["accesses"]) == 2
    assert s["listsTruncated"] is False


def test_a_malformed_payload_does_not_crash_the_report() -> None:
    # Only reachable through direct database tampering (which verification reports separately).
    bad = {
        "sequence": 1,
        "eventId": "x",
        "actorId": "alice",
        "payload": {"accessType": 5, "fields": "balance", "channel": 7, "purpose": ["x"]},
        "occurredAt": "2026-01-10T10:00:00.000000Z",
    }
    s = summarize_accesses([bad])
    assert s["totalAccesses"] == 1
    entry = s["accesses"][0]
    assert entry["accessType"] == "UNKNOWN"
    assert entry["fields"] == [] and entry["channel"] is None and entry["purpose"] is None
    assert s["accessesWithoutPurpose"] == 1
